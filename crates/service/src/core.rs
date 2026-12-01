//! The service state machine: disks, volumes, mounts, drive letters, drive
//! icons and settings.
//!
//! [`Core`] owns all state and runs on one thread (the worker). Everything
//! that touches the OS goes through [`Platform`], so the logic is tested with
//! fakes. Disk discovery (physical disks, image files) happens outside and
//! hands finished [`NewDisk`]s to [`Core::add_disk`].
//!
//! # Who may do what
//!
//! The pipe accepts interactive users (see `ipc_server`). Any signed-in
//! user can list disks, mount and unmount ordinary volumes, eject a disk
//! and change the settings, as anyone at the PC can plug in or pull out a
//! USB stick. Mounted ordinary volumes are readable by every local user,
//! like a USB stick.
//!
//! Encrypted volumes are different. An unlocked volume belongs to the user
//! who unlocked it ([`Caller`]): it is mounted with a security descriptor
//! that only that user, SYSTEM and Administrators pass, and only that user
//! or an administrator may unmount it. Unmounting it (or losing the disk)
//! locks it again: the decrypted file system is dropped, so the next mount
//! needs the password again. Eject stays open to every signed-in user, as
//! pulling the drive out would be; it unmounts (and so locks) every volume
//! of the disk.
//!
//! A physical disk is not mounted while the Windows "Removable Storage
//! Access" policy denies reading removable disks ([`POLICY_REASON`]).
//!
//! # Writing
//!
//! Read-only is the default. A volume is mounted with write access only
//! when all of these hold ([`Core::mount`] with `writable`):
//!
//! * [`Settings::allow_writing`] is on, and a user asked for this mount
//!   with `Mount { writable: true }` (the app asks for consent and shows a
//!   backup warning each time). The service never mounts a volume writable
//!   by itself: automatic mounts are always read-only, and no "always
//!   writable" choice is stored.
//! * The volume has no write refusal (APFS, unsupported HFS+ features, a
//!   volume that can't be read; see `orchardfs_engine`).
//! * The Windows policy does not deny writing to removable disks
//!   ([`WRITE_POLICY_REASON`]) for a physical disk.
//! * No other volume of the same disk is mounted writable: one writer per
//!   disk. The disk is opened for writing ([`Platform::open_writable`])
//!   for that one mount only, and closed when it ends.
//!
//! Every way a writable mount ends syncs it and marks the volume cleanly
//! unmounted ([`Platform::close_mount`]): Unmount, Eject, Windows asking to
//! remove the disk, service stop and system shutdown. System sleep syncs
//! without unmounting ([`Core::sync_writable`]). A disk that vanished
//! (surprise removal) is closed the same way; the writes then fail, which
//! is logged and changes nothing else. Turning [`Settings::allow_writing`]
//! off closes every writable mount and mounts the volume again read-only
//! at the same letter. After a writable mount ends, the read-only view of
//! the volume is opened again ([`Platform::reopen_volume`]), since the old
//! one cached structures that have changed.
//!
//! Who may: as for read-only mounts, any signed-in user may mount and
//! unmount writable volumes and change [`Settings::allow_writing`], as
//! anyone at the PC could plug in and write to a USB stick. A writable
//! volume is writable by every local user, like a FAT-formatted stick.
//! Unmount is not limited to the user who mounted it.

use std::io;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

use orchardfs_engine::OpenedVolume;
use orchardfs_ipc::{Disk, Event, FsKind, Request, Response, Settings, Volume, VolumeState};
use orchardfs_vfs::{BlockDevice, Filesystem, FilesystemMut, FsType};
use tracing::{debug, error, info, warn};

use crate::store::{State, Store};

/// Opens an encrypted volume: `(device, id_suffix, password)`. Runs on its
/// own thread (PBKDF2 can take seconds), so it must be `Send`.
pub type Unlocker = Arc<
    dyn Fn(&Arc<dyn BlockDevice>, &str, &str) -> Result<Arc<dyn Filesystem>, UnlockError>
        + Send
        + Sync,
>;

/// Shown for every volume of a disk that Windows policy blocks.
pub const POLICY_REASON: &str = "Blocked by your organization's removable storage policy";
/// Refusal of a writable mount while Windows policy denies writing.
pub const WRITE_POLICY_REASON: &str =
    "Writing is blocked by your organization's removable storage policy";
/// Refusal of a writable mount while [`Settings::allow_writing`] is off.
pub const WRITING_OFF_REASON: &str =
    "Writing to Mac drives is turned off. Turn it on in Settings first";

/// What [`Platform::mount`] mounts.
pub enum MountFs {
    ReadOnly(Arc<dyn Filesystem>),
    Writable(Arc<dyn FilesystemMut>),
}

/// Where a disk's data comes from, to open it again for writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskSource {
    /// `\\.\PhysicalDriveN`.
    Physical(u32),
    /// A disk image file (developer `--image`).
    Image(PathBuf),
}
/// At most this many volumes of one disk are mounted automatically.
pub const MAX_AUTO_MOUNTS_PER_DISK: usize = 8;
/// Automatic mounting leaves at least this many drive letters free.
pub const KEEP_FREE_LETTERS: usize = 2;

/// OS services used by [`Core`].
pub trait Platform {
    /// A mounted volume. Dropping it unmounts the volume.
    type Mount;

    /// Free drive letters, preferred first.
    fn free_letters(&self) -> Vec<char>;

    /// Mount `fs`. With `owner` (a string SID) only that user, SYSTEM and
    /// Administrators can open the volume; otherwise every local user. On
    /// failure a writable `fs` is left open (the caller closes it).
    fn mount(
        &mut self,
        fs: MountFs,
        letter: char,
        label: &str,
        show_hidden: bool,
        owner: Option<&str>,
    ) -> Result<Self::Mount, String>;

    /// Open the disk for writing (a handle of its own) and volume
    /// `id_suffix` on it with write access.
    fn open_writable(
        &mut self,
        source: &DiskSource,
        id_suffix: &str,
    ) -> Result<Arc<dyn FilesystemMut>, String>;

    /// Make a writable mount's changes durable. Read-only mounts: `Ok`.
    fn sync_mount(&self, mount: &Self::Mount) -> Result<(), String>;

    /// Unmount. A writable volume is synced and marked cleanly unmounted;
    /// `Err` when that failed (the drive letter is gone either way).
    fn close_mount(&mut self, mount: Self::Mount) -> Result<(), String>;

    /// Open volume `id_suffix` of `device` read-only again (after a
    /// writable mount changed it).
    fn reopen_volume(
        &self,
        device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
    ) -> Result<Arc<dyn Filesystem>, String>;

    /// `DriveIcons\<letter>` exists in the registry.
    fn drive_icon_exists(&self, letter: char) -> bool;

    /// `DriveIcons\<letter>\DefaultIcon` is this service's own icon, so the
    /// key is Orchard's to change or delete.
    fn drive_icon_is_ours(&self, letter: char) -> bool;

    /// Write `DriveIcons\<letter>\DefaultIcon` and `DefaultLabel`.
    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()>;

    /// Delete `DriveIcons\<letter>`. Succeeds when it does not exist.
    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()>;

    /// Windows removable storage policy denies reading disks.
    fn removable_storage_denied(&self) -> bool;

    /// Windows removable storage policy denies writing to disks.
    fn removable_write_denied(&self) -> bool;

    /// The function that opens encrypted volumes.
    fn unlocker(&self) -> Unlocker;
}

#[derive(Debug)]
pub enum UnlockError {
    WrongPassword,
    Failed(String),
}

/// Who sent a request: the pipe client's user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// String SID (`S-1-5-21-...`).
    pub sid: String,
    /// SYSTEM, or an elevated member of Administrators.
    pub admin: bool,
}

/// A disk string (name, model) made safe for one log line: control and
/// bidirectional formatting characters are escaped, so a crafted name
/// cannot forge log lines or reorder what a reader sees.
pub fn log_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// A disk with at least one Mac volume, ready to be tracked.
pub struct NewDisk {
    /// `disk<N>` for `\\.\PhysicalDriveN`, `img<N>` for an image file.
    pub id: String,
    pub number: Option<u32>,
    /// Device interface path, for arrival and removal events.
    pub interface: Option<String>,
    /// Plug and Play device instance id of the disk, sent to the app so it
    /// can eject the device in the user's session.
    pub device_instance_id: Option<String>,
    pub model: String,
    pub size: u64,
    pub removable: bool,
    /// The image file, for a disk image (`number` is `None`).
    pub image: Option<PathBuf>,
    pub device: Arc<dyn BlockDevice>,
    pub volumes: Vec<OpenedVolume>,
}

/// What is left of a disk after [`Core::remove_disk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub number: Option<u32>,
    pub interface: Option<String>,
}

/// An unlock in progress: started by [`Core::begin_unlock`], run with
/// [`UnlockJob::run`] (on any thread), finished by [`Core::finish_unlock`].
pub struct UnlockJob {
    pub volume_id: String,
    device: Arc<dyn BlockDevice>,
    id_suffix: String,
}

impl UnlockJob {
    pub fn run(
        &self,
        unlocker: &Unlocker,
        password: &str,
    ) -> Result<Arc<dyn Filesystem>, UnlockError> {
        unlocker(&self.device, &self.id_suffix, password)
    }
}

struct DiskEntry<M> {
    id: String,
    number: Option<u32>,
    interface: Option<String>,
    device_instance_id: Option<String>,
    model: String,
    size: u64,
    removable: bool,
    image: Option<PathBuf>,
    device: Arc<dyn BlockDevice>,
    volumes: Vec<VolEntry<M>>,
}

impl<M> DiskEntry<M> {
    fn source(&self) -> Option<DiskSource> {
        match (self.number, &self.image) {
            (Some(n), _) => Some(DiskSource::Physical(n)),
            (None, Some(p)) => Some(DiskSource::Image(p.clone())),
            (None, None) => None,
        }
    }
}

/// A mounted volume.
struct Mounted<M> {
    letter: char,
    handle: M,
    writable: bool,
}

struct VolEntry<M> {
    id: String,
    id_suffix: String,
    name: String,
    fs_kind: FsKind,
    size: u64,
    free: u64,
    encrypted: bool,
    /// Encrypted and waiting for a password.
    locked: bool,
    /// An unlock of this volume is running.
    unlocking: bool,
    /// User (SID) who unlocked this volume; `None` for ordinary volumes.
    owner: Option<String>,
    fs: Option<Arc<dyn Filesystem>>,
    unavailable: Option<String>,
    /// Why the volume can't be mounted writable (from the engine).
    write_refusal: Option<String>,
    mount: Option<Mounted<M>>,
}

impl<M> VolEntry<M> {
    fn new(disk_id: &str, v: OpenedVolume) -> Self {
        Self {
            locked: v.is_locked(),
            id: format!("{disk_id}/{}", v.id_suffix),
            id_suffix: v.id_suffix,
            name: v.name,
            fs_kind: fs_kind(v.fs_type),
            size: v.size,
            free: v.free,
            encrypted: v.encrypted,
            unlocking: false,
            owner: None,
            fs: v.fs,
            unavailable: v.unavailable_reason,
            write_refusal: v.write_refusal,
            mount: None,
        }
    }

    fn state(&self) -> VolumeState {
        match (&self.mount, &self.fs) {
            (Some(m), _) => VolumeState::Mounted { letter: m.letter },
            (None, Some(_)) => VolumeState::Unmounted,
            (None, None) if self.locked => VolumeState::Locked,
            (None, None) => VolumeState::Unavailable {
                reason: self
                    .unavailable
                    .clone()
                    .unwrap_or_else(|| "cannot be read".into()),
            },
        }
    }

    /// `caller` may mount or unmount this volume.
    fn allows(&self, caller: &Caller) -> bool {
        self.owner
            .as_deref()
            .is_none_or(|o| caller.admin || o.eq_ignore_ascii_case(&caller.sid))
    }

    /// Drop the decrypted file system of an unlocked volume.
    fn relock(&mut self) {
        if self.owner.take().is_some() {
            self.fs = None;
            self.locked = true;
            self.unavailable = None;
        }
    }

    fn to_ipc(&self) -> Volume {
        Volume {
            id: self.id.clone(),
            name: self.name.clone(),
            fs: self.fs_kind,
            size_bytes: self.size,
            free_bytes: self.free,
            encrypted: self.encrypted,
            state: self.state(),
            writable: self.mount.as_ref().is_some_and(|m| m.writable),
            write_refusal: self.write_refusal.clone(),
        }
    }

    fn mounted_writable(&self) -> bool {
        self.mount.as_ref().is_some_and(|m| m.writable)
    }
}

fn fs_kind(t: FsType) -> FsKind {
    match t {
        FsType::HfsPlus => FsKind::HfsPlus,
        FsType::Hfsx => FsKind::Hfsx,
        FsType::Apfs => FsKind::Apfs,
    }
}

fn uuid_key(fs: &dyn Filesystem) -> Option<String> {
    let uuid = fs.volume_info().uuid?;
    Some(uuid.iter().map(|b| format!("{b:02x}")).collect())
}

/// Choose a drive letter. `requested` must be free. Otherwise `preferred`
/// (the letter this volume had last time) if free, else the first free one
/// (the platform lists the lowest first).
pub fn pick_letter(
    requested: Option<char>,
    preferred: Option<char>,
    free: &[char],
) -> Result<char, String> {
    if let Some(c) = requested {
        let c = c.to_ascii_uppercase();
        if !c.is_ascii_uppercase() {
            return Err(format!("'{c}' is not a drive letter"));
        }
        return if free.contains(&c) {
            Ok(c)
        } else {
            Err(format!("drive {c}: is already in use"))
        };
    }
    match preferred {
        Some(p) if free.contains(&p) => Ok(p),
        _ => free
            .first()
            .copied()
            .ok_or_else(|| "no free drive letter".to_string()),
    }
}

/// A request as it may appear in the log. Passwords never do.
pub fn request_summary(req: &Request) -> String {
    match req {
        Request::Unlock {
            volume_id, letter, ..
        } => {
            format!("Unlock {{ volume_id: {volume_id:?}, letter: {letter:?}, password: <hidden> }}")
        }
        other => format!("{other:?}"),
    }
}

pub struct Core<P: Platform> {
    platform: P,
    store: Store,
    settings: Settings,
    state: State,
    disks: Vec<DiskEntry<P::Mount>>,
    subscribers: Vec<SyncSender<Event>>,
}

impl<P: Platform> Core<P> {
    /// Load settings and state, and delete drive icon keys left by a
    /// previous run that did not stop cleanly.
    pub fn new(platform: P, store: Store) -> Self {
        let settings = store.load_settings();
        let state = store.load_state();
        let mut core = Self {
            platform,
            store,
            settings,
            state,
            disks: Vec::new(),
            subscribers: Vec::new(),
        };
        core.clean_drive_icons();
        core
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Add an event subscriber. Its queue is bounded: a subscriber that
    /// falls behind (queue full) is dropped, which closes its connection.
    pub fn subscribe(&mut self, tx: SyncSender<Event>) {
        self.subscribers.push(tx);
    }

    pub fn disks(&self) -> Vec<Disk> {
        self.disks
            .iter()
            .map(|d| Disk {
                id: d.id.clone(),
                number: d.number,
                model: d.model.clone(),
                size_bytes: d.size,
                removable: d.removable,
                device_instance_id: d.device_instance_id.clone(),
                volumes: d.volumes.iter().map(VolEntry::to_ipc).collect(),
            })
            .collect()
    }

    pub fn has_disk(&self, id: &str) -> bool {
        self.disks.iter().any(|d| d.id == id)
    }

    /// Id of the disk with this device interface path (case-insensitive).
    pub fn disk_by_interface(&self, path: &str) -> Option<String> {
        self.disks
            .iter()
            .find(|d| {
                d.interface
                    .as_deref()
                    .is_some_and(|i| i.eq_ignore_ascii_case(path))
            })
            .map(|d| d.id.clone())
    }

    /// The disk is a physical disk and Windows policy blocks it.
    fn blocked(&self, number: Option<u32>) -> bool {
        number.is_some() && self.platform.removable_storage_denied()
    }

    /// Start tracking a disk. Disks without volumes, or already tracked,
    /// are ignored (returns `false`). With `auto_mount` and the
    /// `auto_mount` setting, readable volumes are mounted: at most
    /// [`MAX_AUTO_MOUNTS_PER_DISK`], and never the last
    /// [`KEEP_FREE_LETTERS`] free drive letters. A physical disk blocked by
    /// the removable storage policy is listed with every volume unavailable.
    pub fn add_disk(&mut self, disk: NewDisk, auto_mount: bool) -> bool {
        if disk.volumes.is_empty() || self.has_disk(&disk.id) {
            return false;
        }
        let blocked = self.blocked(disk.number);
        let mut volumes: Vec<VolEntry<P::Mount>> = disk
            .volumes
            .into_iter()
            .map(|v| VolEntry::new(&disk.id, v))
            .collect();
        info!(
            disk = %disk.id,
            model = %log_safe(&disk.model),
            volumes = volumes.len(),
            "Mac disk found"
        );
        if blocked {
            warn!(disk = %disk.id, "{POLICY_REASON}: not mounted");
            for v in &mut volumes {
                v.fs = None;
                v.locked = false;
                v.unavailable = Some(POLICY_REASON.into());
            }
        }
        let mountable: Vec<String> = volumes
            .iter()
            .filter(|v| v.fs.is_some())
            .map(|v| v.id.clone())
            .collect();
        self.disks.push(DiskEntry {
            id: disk.id,
            number: disk.number,
            interface: disk.interface,
            device_instance_id: disk.device_instance_id,
            model: disk.model,
            size: disk.size,
            removable: disk.removable,
            image: disk.image,
            device: disk.device,
            volumes,
        });
        self.emit_disks();
        if auto_mount && self.settings.auto_mount {
            if mountable.len() > MAX_AUTO_MOUNTS_PER_DISK {
                warn!(
                    volumes = mountable.len(),
                    "only the first {MAX_AUTO_MOUNTS_PER_DISK} volumes are mounted automatically"
                );
            }
            for id in mountable.into_iter().take(MAX_AUTO_MOUNTS_PER_DISK) {
                if self.platform.free_letters().len() <= KEEP_FREE_LETTERS {
                    warn!(volume = %id, "not mounted automatically: few drive letters are free");
                    break;
                }
                if let Err(message) = self.mount(&id, None, None, false) {
                    warn!(volume = %id, "auto-mount failed: {}", log_safe(&message));
                    self.emit(Event::Error {
                        volume_id: Some(id),
                        message,
                    });
                }
            }
        }
        true
    }

    /// Unmount every volume of the disk and forget it. The block device is
    /// released when the last reference (held by the mounts) is gone.
    pub fn remove_disk(&mut self, id: &str) -> Option<Removed> {
        let pos = self.disks.iter().position(|d| d.id == id)?;
        let disk = self.disks.remove(pos);
        for vol in disk.volumes {
            if let Some(m) = vol.mount {
                let letter = m.letter;
                if let Err(message) = self.close(&vol.id, m) {
                    self.emit(Event::Error {
                        volume_id: Some(vol.id.clone()),
                        message,
                    });
                }
                self.release_drive_icon(letter);
                info!(volume = %vol.id, %letter, "unmounted");
                self.emit(Event::Unmounted { volume_id: vol.id });
            }
        }
        let refs = Arc::strong_count(&disk.device);
        if refs > 1 {
            warn!(disk = %id, refs, "device still referenced after release");
        }
        info!(disk = %id, "disk released");
        self.emit_disks();
        Some(Removed {
            number: disk.number,
            interface: disk.interface,
        })
    }

    /// Unmount everything (service stop).
    pub fn shutdown(&mut self) {
        let ids: Vec<String> = self.disks.iter().map(|d| d.id.clone()).collect();
        for id in ids {
            self.remove_disk(&id);
        }
    }

    /// Answer a request from `caller`. `Hello`, `Subscribe` and `Eject` are
    /// handled by the caller of this function (they need the connection or
    /// the device layer). `Unlock` runs here synchronously; the worker
    /// runs it on its own thread instead ([`Core::begin_unlock`]).
    pub fn handle(&mut self, req: Request, caller: &Caller) -> Response {
        match req {
            Request::ListDisks => Response::Disks {
                disks: self.disks(),
            },
            Request::Mount {
                volume_id,
                letter,
                writable,
            } => result_response(
                self.mount(&volume_id, letter, Some(caller), writable)
                    .map(|_| ()),
            ),
            Request::Unmount { volume_id } => result_response(self.unmount(&volume_id, caller)),
            Request::Unlock {
                volume_id,
                password,
                letter,
            } => match self.begin_unlock(&volume_id) {
                Ok(job) => {
                    let result = job.run(&self.platform.unlocker(), &password);
                    self.finish_unlock(job, result, letter, caller)
                }
                Err(resp) => resp,
            },
            Request::GetSettings => Response::Settings {
                settings: self.settings.clone(),
            },
            Request::SetSettings { settings } => {
                info!(?settings, user = %caller.sid, "settings changed");
                let writing_off = self.settings.allow_writing && !settings.allow_writing;
                if settings.allow_writing && !self.settings.allow_writing {
                    warn!(user = %caller.sid, "writing to Mac drives turned on");
                }
                self.settings = settings;
                let saved = self.store.save_settings(&self.settings);
                if writing_off {
                    self.writing_turned_off();
                }
                match saved {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error {
                        message: format!("settings apply now but could not be saved: {e}"),
                    },
                }
            }
            Request::Hello { .. } | Request::Subscribe | Request::Eject { .. } => Response::Error {
                message: "request not supported here".into(),
            },
        }
    }

    fn find(&self, volume_id: &str) -> Option<(usize, usize)> {
        self.disks.iter().enumerate().find_map(|(d, disk)| {
            disk.volumes
                .iter()
                .position(|v| v.id == volume_id)
                .map(|v| (d, v))
        })
    }

    /// Why volume `(d, v)` may not be mounted writable for `caller` now
    /// (see the module documentation, "Writing").
    fn write_refused(&self, d: usize, v: usize, caller: Option<&Caller>) -> Option<String> {
        let disk = &self.disks[d];
        let vol = &disk.volumes[v];
        if caller.is_none() {
            return Some("the service never mounts a volume with write access by itself".into());
        }
        if !self.settings.allow_writing {
            return Some(WRITING_OFF_REASON.into());
        }
        if let Some(reason) = &vol.write_refusal {
            return Some(format!(
                "{} can't be mounted with write access: {reason}",
                vol.name
            ));
        }
        if disk.number.is_some() && self.platform.removable_write_denied() {
            return Some(WRITE_POLICY_REASON.into());
        }
        if let Some(other) = disk.volumes.iter().find(|o| o.mounted_writable()) {
            return Some(format!(
                "{} of this disk is already mounted with write access; \
                 only one volume per disk can be",
                other.name
            ));
        }
        if disk.source().is_none() {
            return Some("this disk can't be opened for writing".into());
        }
        None
    }

    /// Mount a volume; returns its drive letter. `caller` `None`: the
    /// service itself (auto-mount). `writable`: with write access, if the
    /// rules in the module documentation allow it.
    pub fn mount(
        &mut self,
        volume_id: &str,
        letter: Option<char>,
        caller: Option<&Caller>,
        writable: bool,
    ) -> Result<char, String> {
        let (d, v) = self
            .find(volume_id)
            .ok_or_else(|| format!("no volume {volume_id}"))?;
        if self.blocked(self.disks[d].number) {
            return Err(POLICY_REASON.into());
        }
        let vol = &self.disks[d].volumes[v];
        if let Some(m) = &vol.mount {
            return Err(format!("{} is already mounted at {}:", vol.name, m.letter));
        }
        if caller.is_some_and(|c| !vol.allows(c)) {
            return Err(format!("{} was unlocked by another user", vol.name));
        }
        let fs = match (&vol.fs, vol.state()) {
            (Some(fs), _) => fs.clone(),
            (None, VolumeState::Locked) => {
                return Err(format!(
                    "{} is encrypted: unlock it with its password first",
                    vol.name
                ))
            }
            (None, VolumeState::Unavailable { reason }) => return Err(reason),
            (None, _) => return Err(format!("{} cannot be read", vol.name)),
        };
        let name = vol.name.clone();
        let owner = vol.owner.clone();
        let id_suffix = vol.id_suffix.clone();
        if writable {
            if let Some(reason) = self.write_refused(d, v, caller) {
                info!(volume = %volume_id, "writable mount refused: {}", log_safe(&reason));
                return Err(reason);
            }
        }
        let uuid = uuid_key(&*fs);
        let preferred = uuid
            .as_ref()
            .and_then(|u| self.state.letters.get(u).copied());
        let letter = pick_letter(letter, preferred, &self.platform.free_letters())?;
        let show_hidden = self.settings.show_hidden_files;
        let mount = if writable {
            let source = self.disks[d].source().expect("checked by write_refused");
            let rw = self
                .platform
                .open_writable(&source, &id_suffix)
                .map_err(|e| {
                    warn!(volume = %volume_id, "cannot open for writing: {}", log_safe(&e));
                    format!("{name} can't be opened for writing: {e}")
                })?;
            match self.platform.mount(
                MountFs::Writable(rw.clone()),
                letter,
                &name,
                show_hidden,
                owner.as_deref(),
            ) {
                Ok(m) => m,
                Err(e) => {
                    // Opening may already have marked the volume in use.
                    if let Err(u) = rw.unmount() {
                        error!(volume = %volume_id, "cannot close the unmounted volume: {u}");
                    }
                    return Err(e);
                }
            }
        } else {
            self.platform.mount(
                MountFs::ReadOnly(fs),
                letter,
                &name,
                show_hidden,
                owner.as_deref(),
            )?
        };
        self.disks[d].volumes[v].mount = Some(Mounted {
            letter,
            handle: mount,
            writable,
        });
        if let Some(u) = uuid {
            self.state.letters.insert(u, letter);
        }
        self.apply_drive_icon(letter, &name);
        info!(
            volume = %volume_id,
            %letter,
            name = %log_safe(&name),
            owner = owner.as_deref().unwrap_or("all users"),
            mode = if writable { "WRITABLE" } else { "read-only" },
            user = caller.map_or("service", |c| c.sid.as_str()),
            "mounted"
        );
        self.emit(Event::Mounted {
            volume_id: volume_id.to_string(),
            letter,
        });
        self.emit_disks();
        Ok(letter)
    }

    /// Unmount a volume. An unlocked encrypted volume may be unmounted only
    /// by the user who unlocked it or an administrator, and is locked again.
    pub fn unmount(&mut self, volume_id: &str, caller: &Caller) -> Result<(), String> {
        let (d, v) = self
            .find(volume_id)
            .ok_or_else(|| format!("no volume {volume_id}"))?;
        let vol = &self.disks[d].volumes[v];
        if vol.mount.is_none() {
            return Err("the volume is not mounted".to_string());
        }
        if !vol.allows(caller) {
            return Err(format!(
                "{} was unlocked by another user; only that user or an administrator can unmount it",
                vol.name
            ));
        }
        let (_, closed) = self.unmount_at(d, v);
        self.emit_disks();
        closed.map_err(|e| {
            format!(
                "{} was unmounted, but its changes may not all have been saved: {e}",
                self.disks[d].volumes[v].name
            )
        })
    }

    /// Unmount volume `(d, v)` (mounted): close the mount, release the
    /// drive letter, re-open the read-only view after a writable mount and
    /// lock an unlocked volume again. Returns the letter it had and whether
    /// a writable volume closed cleanly. Emits `Unmounted`, not
    /// `DisksChanged`.
    fn unmount_at(&mut self, d: usize, v: usize) -> (char, Result<(), String>) {
        let m = self.disks[d].volumes[v]
            .mount
            .take()
            .expect("caller checked that the volume is mounted");
        let (letter, writable) = (m.letter, m.writable);
        let volume_id = self.disks[d].volumes[v].id.clone();
        let closed = self.close(&volume_id, m);
        if writable {
            let device = self.disks[d].device.clone();
            let vol = &mut self.disks[d].volumes[v];
            match self.platform.reopen_volume(&device, &vol.id_suffix) {
                Ok(fs) => {
                    let info = fs.volume_info();
                    vol.size = info.total_bytes;
                    vol.free = info.free_bytes;
                    vol.fs = Some(fs);
                }
                Err(e) => {
                    warn!(volume = %volume_id, "cannot read the volume again: {}", log_safe(&e));
                    vol.fs = None;
                    vol.unavailable = Some(format!("cannot read the volume again: {e}"));
                }
            }
        }
        self.disks[d].volumes[v].relock();
        self.release_drive_icon(letter);
        info!(volume = %volume_id, %letter, "unmounted");
        self.emit(Event::Unmounted { volume_id });
        (letter, closed)
    }

    /// Close a mount through the platform and log how a writable one ended.
    fn close(&mut self, volume_id: &str, m: Mounted<P::Mount>) -> Result<(), String> {
        let writable = m.writable;
        let result = self.platform.close_mount(m.handle);
        match (&result, writable) {
            (Ok(()), true) => {
                info!(volume = %volume_id, "writable volume synced and closed cleanly")
            }
            (Err(e), true) => error!(
                volume = %volume_id,
                "writable volume NOT closed cleanly: {}",
                log_safe(e)
            ),
            (Err(e), false) => warn!(volume = %volume_id, "unmount: {}", log_safe(e)),
            (Ok(()), false) => {}
        }
        result
    }

    /// Make the changes of every writable mount durable (system sleep).
    pub fn sync_writable(&mut self) {
        for disk in &self.disks {
            for vol in &disk.volumes {
                let Some(m) = vol.mount.as_ref().filter(|m| m.writable) else {
                    continue;
                };
                match self.platform.sync_mount(&m.handle) {
                    Ok(()) => info!(volume = %vol.id, "writable volume synced"),
                    Err(e) => error!(volume = %vol.id, "sync failed: {}", log_safe(&e)),
                }
            }
        }
    }

    /// [`Settings::allow_writing`] was turned off: close every writable
    /// mount and mount the volume again read-only at the same letter.
    fn writing_turned_off(&mut self) {
        let writable: Vec<(usize, usize)> = self
            .disks
            .iter()
            .enumerate()
            .flat_map(|(d, disk)| {
                disk.volumes
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| v.mounted_writable())
                    .map(move |(v, _)| (d, v))
            })
            .collect();
        for (d, v) in writable {
            let volume_id = self.disks[d].volumes[v].id.clone();
            info!(volume = %volume_id, "writing turned off: mounting read-only");
            let (letter, closed) = self.unmount_at(d, v);
            if let Err(message) = closed {
                self.emit(Event::Error {
                    volume_id: Some(volume_id.clone()),
                    message,
                });
            }
            if let Err(message) = self.mount(&volume_id, Some(letter), None, false) {
                warn!(volume = %volume_id, "read-only remount failed: {}", log_safe(&message));
                self.emit(Event::Error {
                    volume_id: Some(volume_id),
                    message,
                });
            }
        }
        self.emit_disks();
    }

    /// Check that `volume_id` can be unlocked now and mark it as unlocking
    /// (one unlock per volume at a time).
    pub fn begin_unlock(&mut self, volume_id: &str) -> Result<UnlockJob, Response> {
        let error = |message: String| Response::Error { message };
        let (d, v) = self
            .find(volume_id)
            .ok_or_else(|| error(format!("no volume {volume_id}")))?;
        if self.blocked(self.disks[d].number) {
            return Err(error(POLICY_REASON.into()));
        }
        let device = self.disks[d].device.clone();
        let vol = &mut self.disks[d].volumes[v];
        if vol.state() != VolumeState::Locked {
            return Err(error("the volume is not locked".into()));
        }
        if vol.unlocking {
            return Err(error("this volume is already being unlocked".into()));
        }
        vol.unlocking = true;
        Ok(UnlockJob {
            volume_id: volume_id.to_string(),
            device,
            id_suffix: vol.id_suffix.clone(),
        })
    }

    /// Apply the result of an unlock: on success the volume belongs to
    /// `caller` and is mounted for that user only. If the disk went away or
    /// was replaced meanwhile, the result is dropped.
    pub fn finish_unlock(
        &mut self,
        job: UnlockJob,
        result: Result<Arc<dyn Filesystem>, UnlockError>,
        letter: Option<char>,
        caller: &Caller,
    ) -> Response {
        let volume_id = job.volume_id.as_str();
        let found = self
            .find(volume_id)
            .filter(|&(d, _)| Arc::ptr_eq(&self.disks[d].device, &job.device));
        let Some((d, v)) = found else {
            return Response::Error {
                message: "the disk was removed during the unlock".into(),
            };
        };
        let vol = &mut self.disks[d].volumes[v];
        vol.unlocking = false;
        match result {
            Ok(fs) if vol.state() == VolumeState::Locked => {
                info!(volume = %volume_id, user = %caller.sid, "unlocked");
                vol.fs = Some(fs);
                vol.locked = false;
                vol.unavailable = None;
                vol.owner = Some(caller.sid.clone());
                match self.mount(volume_id, letter, Some(caller), false) {
                    Ok(_) => Response::Ok,
                    Err(message) => {
                        // Not mounted: do not keep the decrypted volume.
                        self.disks[d].volumes[v].relock();
                        self.emit_disks();
                        Response::Error { message }
                    }
                }
            }
            Ok(_) => Response::Error {
                message: "the volume is not locked".into(),
            },
            Err(UnlockError::WrongPassword) => {
                info!(volume = %volume_id, "unlock failed: wrong password");
                Response::WrongPassword
            }
            Err(UnlockError::Failed(message)) => {
                warn!(volume = %volume_id, "unlock failed: {}", log_safe(&message));
                Response::Error { message }
            }
        }
    }

    /// The platform's unlock function (for the worker's unlock thread).
    pub fn unlocker(&self) -> Unlocker {
        self.platform.unlocker()
    }

    /// Set the Explorer icon and label for `letter`, unless another program
    /// owns `DriveIcons\<letter>`. The letter is recorded before the key is
    /// written, so a crash in between still gets cleaned up at next start.
    fn apply_drive_icon(&mut self, letter: char, label: &str) {
        if self.platform.drive_icon_exists(letter) && !self.platform.drive_icon_is_ours(letter) {
            debug!(%letter, "DriveIcons key exists and was not created by Orchard; left alone");
            self.state.drive_icons.remove(&letter);
            self.save_state();
            return;
        }
        self.state.drive_icons.insert(letter);
        self.save_state();
        if let Err(e) = self.platform.set_drive_icon(letter, label) {
            warn!(%letter, "cannot set the drive icon: {e}");
            if self.platform.clear_drive_icon(letter).is_ok() {
                self.state.drive_icons.remove(&letter);
                self.save_state();
            }
        }
    }

    /// Delete `DriveIcons\<letter>` if state.json says Orchard created it
    /// and its `DefaultIcon` still is Orchard's icon. `state.json` alone is
    /// not trusted: a key with another icon is never deleted.
    fn clear_own_drive_icon(&mut self, letter: char) -> io::Result<()> {
        if self.platform.drive_icon_exists(letter) && !self.platform.drive_icon_is_ours(letter) {
            warn!(%letter, "DriveIcons key is not Orchard's any more; left alone");
            return Ok(());
        }
        self.platform.clear_drive_icon(letter)
    }

    fn release_drive_icon(&mut self, letter: char) {
        if !self.state.drive_icons.contains(&letter) {
            return;
        }
        match self.clear_own_drive_icon(letter) {
            Ok(()) => {
                self.state.drive_icons.remove(&letter);
                self.save_state();
            }
            Err(e) => warn!(%letter, "cannot remove the drive icon: {e}"),
        }
    }

    fn clean_drive_icons(&mut self) {
        let letters: Vec<char> = self.state.drive_icons.iter().copied().collect();
        if letters.is_empty() {
            return;
        }
        for letter in letters {
            if !letter.is_ascii_uppercase() {
                self.state.drive_icons.remove(&letter);
                continue;
            }
            match self.clear_own_drive_icon(letter) {
                Ok(()) => {
                    debug!(%letter, "removed leftover drive icon");
                    self.state.drive_icons.remove(&letter);
                }
                Err(e) => warn!(%letter, "cannot remove leftover drive icon: {e}"),
            }
        }
        self.save_state();
    }

    fn save_state(&self) {
        if !self.store.persistent() {
            return;
        }
        if let Err(e) = self.store.save_state(&self.state) {
            warn!(
                "cannot save {}: {e}",
                self.store.dir().join("state.json").display()
            );
        }
    }

    fn emit(&mut self, event: Event) {
        self.subscribers
            .retain(|s| match s.try_send(event.clone()) {
                Ok(()) => true,
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    warn!("an event subscriber fell behind; disconnecting it");
                    false
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
            });
    }

    fn emit_disks(&mut self) {
        let disks = self.disks();
        self.emit(Event::DisksChanged { disks });
    }
}

fn result_response(r: Result<(), String>) -> Response {
    match r {
        Ok(()) => Response::Ok,
        Err(message) => Response::Error { message },
    }
}

#[cfg(test)]
mod tests;
