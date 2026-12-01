//! The service state machine: disks, volumes, mounts, drive letters, drive
//! icons and settings.
//!
//! [`Core`] owns all state and runs on one thread (the worker). Everything
//! that touches the OS goes through [`Platform`], so the logic is tested with
//! fakes. Disk discovery (physical disks, image files) happens outside and
//! hands finished [`NewDisk`]s to [`Core::add_disk`].

use std::io;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use orchardfs_engine::OpenedVolume;
use orchardfs_ipc::{Disk, Event, FsKind, Request, Response, Settings, Volume, VolumeState};
use orchardfs_vfs::{BlockDevice, Filesystem, FsType};
use tracing::{debug, info, warn};

use crate::store::{State, Store};

/// OS services used by [`Core`].
pub trait Platform {
    /// A mounted volume. Dropping it unmounts the volume.
    type Mount;

    /// Free drive letters, preferred first.
    fn free_letters(&self) -> Vec<char>;

    fn mount(
        &mut self,
        fs: Arc<dyn Filesystem>,
        letter: char,
        label: &str,
        show_hidden: bool,
    ) -> Result<Self::Mount, String>;

    /// `DriveIcons\<letter>` exists in the registry.
    fn drive_icon_exists(&self, letter: char) -> bool;

    /// Write `DriveIcons\<letter>\DefaultIcon` and `DefaultLabel`.
    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()>;

    /// Delete `DriveIcons\<letter>`. Succeeds when it does not exist.
    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()>;

    /// Open the encrypted volume `id_suffix` (see
    /// [`OpenedVolume::id_suffix`]) of `device` with `password`.
    fn unlock(
        &self,
        device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
        password: &str,
    ) -> Result<Arc<dyn Filesystem>, UnlockError>;
}

#[derive(Debug)]
pub enum UnlockError {
    WrongPassword,
    Failed(String),
}

/// A disk with at least one Mac volume, ready to be tracked.
pub struct NewDisk {
    /// `disk<N>` for `\\.\PhysicalDriveN`, `img<N>` for an image file.
    pub id: String,
    pub number: Option<u32>,
    /// Device interface path, for removal events and eject.
    pub interface: Option<String>,
    pub model: String,
    pub size: u64,
    pub removable: bool,
    pub device: Arc<dyn BlockDevice>,
    pub volumes: Vec<OpenedVolume>,
}

/// What is left of a disk after [`Core::remove_disk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed {
    pub number: Option<u32>,
    pub interface: Option<String>,
}

struct DiskEntry<M> {
    id: String,
    number: Option<u32>,
    interface: Option<String>,
    model: String,
    size: u64,
    removable: bool,
    device: Arc<dyn BlockDevice>,
    volumes: Vec<VolEntry<M>>,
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
    fs: Option<Arc<dyn Filesystem>>,
    unavailable: Option<String>,
    mount: Option<(char, M)>,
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
            fs: v.fs,
            unavailable: v.unavailable_reason,
            mount: None,
        }
    }

    fn state(&self) -> VolumeState {
        match (&self.mount, &self.fs) {
            (Some((letter, _)), _) => VolumeState::Mounted { letter: *letter },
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

    fn to_ipc(&self) -> Volume {
        Volume {
            id: self.id.clone(),
            name: self.name.clone(),
            fs: self.fs_kind,
            size_bytes: self.size,
            free_bytes: self.free,
            encrypted: self.encrypted,
            state: self.state(),
        }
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
/// (the letter this volume had last time) if free, else the first free one.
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
    subscribers: Vec<Sender<Event>>,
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

    pub fn subscribe(&mut self, tx: Sender<Event>) {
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

    /// Start tracking a disk. Disks without volumes, or already tracked,
    /// are ignored (returns `false`). With `auto_mount` and the
    /// `auto_mount` setting, every readable volume is mounted.
    pub fn add_disk(&mut self, disk: NewDisk, auto_mount: bool) -> bool {
        if disk.volumes.is_empty() || self.has_disk(&disk.id) {
            return false;
        }
        let volumes: Vec<VolEntry<P::Mount>> = disk
            .volumes
            .into_iter()
            .map(|v| VolEntry::new(&disk.id, v))
            .collect();
        info!(
            disk = %disk.id,
            model = %disk.model,
            volumes = volumes.len(),
            "Mac disk found"
        );
        let mountable: Vec<String> = volumes
            .iter()
            .filter(|v| v.fs.is_some())
            .map(|v| v.id.clone())
            .collect();
        self.disks.push(DiskEntry {
            id: disk.id,
            number: disk.number,
            interface: disk.interface,
            model: disk.model,
            size: disk.size,
            removable: disk.removable,
            device: disk.device,
            volumes,
        });
        self.emit_disks();
        if auto_mount && self.settings.auto_mount {
            for id in mountable {
                if let Err(message) = self.mount(&id, None) {
                    warn!(volume = %id, "auto-mount failed: {message}");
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
            if let Some((letter, mount)) = vol.mount {
                drop(mount);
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

    /// Answer a request. `Hello`, `Subscribe` and `Eject` are handled by the
    /// caller (they need the connection or the device layer).
    pub fn handle(&mut self, req: Request) -> Response {
        match req {
            Request::ListDisks => Response::Disks {
                disks: self.disks(),
            },
            Request::Mount { volume_id, letter } => {
                result_response(self.mount(&volume_id, letter).map(|_| ()))
            }
            Request::Unmount { volume_id } => result_response(self.unmount(&volume_id)),
            Request::Unlock {
                volume_id,
                password,
                letter,
            } => self.unlock(&volume_id, &password, letter),
            Request::GetSettings => Response::Settings {
                settings: self.settings.clone(),
            },
            Request::SetSettings { settings } => {
                info!(?settings, "settings changed");
                self.settings = settings;
                match self.store.save_settings(&self.settings) {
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

    /// Mount a volume; returns its drive letter.
    pub fn mount(&mut self, volume_id: &str, letter: Option<char>) -> Result<char, String> {
        let (d, v) = self
            .find(volume_id)
            .ok_or_else(|| format!("no volume {volume_id}"))?;
        let vol = &self.disks[d].volumes[v];
        if let Some((l, _)) = &vol.mount {
            return Err(format!("{} is already mounted at {l}:", vol.name));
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
        let uuid = uuid_key(&*fs);
        let preferred = uuid
            .as_ref()
            .and_then(|u| self.state.letters.get(u).copied());
        let letter = pick_letter(letter, preferred, &self.platform.free_letters())?;
        let show_hidden = self.settings.show_hidden_files;
        let mount = self.platform.mount(fs, letter, &name, show_hidden)?;
        self.disks[d].volumes[v].mount = Some((letter, mount));
        if let Some(u) = uuid {
            self.state.letters.insert(u, letter);
        }
        self.apply_drive_icon(letter, &name);
        info!(volume = %volume_id, %letter, name = %name, "mounted");
        self.emit(Event::Mounted {
            volume_id: volume_id.to_string(),
            letter,
        });
        self.emit_disks();
        Ok(letter)
    }

    pub fn unmount(&mut self, volume_id: &str) -> Result<(), String> {
        let (d, v) = self
            .find(volume_id)
            .ok_or_else(|| format!("no volume {volume_id}"))?;
        let (letter, mount) = self.disks[d].volumes[v]
            .mount
            .take()
            .ok_or_else(|| "the volume is not mounted".to_string())?;
        drop(mount);
        self.release_drive_icon(letter);
        info!(volume = %volume_id, %letter, "unmounted");
        self.emit(Event::Unmounted {
            volume_id: volume_id.to_string(),
        });
        self.emit_disks();
        Ok(())
    }

    fn unlock(&mut self, volume_id: &str, password: &str, letter: Option<char>) -> Response {
        let Some((d, v)) = self.find(volume_id) else {
            return Response::Error {
                message: format!("no volume {volume_id}"),
            };
        };
        if self.disks[d].volumes[v].state() != VolumeState::Locked {
            return Response::Error {
                message: "the volume is not locked".into(),
            };
        }
        let device = self.disks[d].device.clone();
        let suffix = self.disks[d].volumes[v].id_suffix.clone();
        match self.platform.unlock(&device, &suffix, password) {
            Ok(fs) => {
                info!(volume = %volume_id, "unlocked");
                let vol = &mut self.disks[d].volumes[v];
                vol.fs = Some(fs);
                vol.locked = false;
                vol.unavailable = None;
                self.emit_disks();
                result_response(self.mount(volume_id, letter).map(|_| ()))
            }
            Err(UnlockError::WrongPassword) => {
                info!(volume = %volume_id, "unlock failed: wrong password");
                Response::WrongPassword
            }
            Err(UnlockError::Failed(message)) => {
                warn!(volume = %volume_id, "unlock failed: {message}");
                Response::Error { message }
            }
        }
    }

    /// Set the Explorer icon and label for `letter`, unless another program
    /// owns `DriveIcons\<letter>`. The letter is recorded before the key is
    /// written, so a crash in between still gets cleaned up at next start.
    fn apply_drive_icon(&mut self, letter: char, label: &str) {
        let ours = self.state.drive_icons.contains(&letter);
        if !ours && self.platform.drive_icon_exists(letter) {
            debug!(%letter, "DriveIcons key exists and was not created by Orchard; left alone");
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

    fn release_drive_icon(&mut self, letter: char) {
        if !self.state.drive_icons.contains(&letter) {
            return;
        }
        match self.platform.clear_drive_icon(letter) {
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
            match self.platform.clear_drive_icon(letter) {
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
        if let Err(e) = self.store.save_state(&self.state) {
            warn!(
                "cannot save {}: {e}",
                self.store.dir().join("state.json").display()
            );
        }
    }

    fn emit(&mut self, event: Event) {
        self.subscribers.retain(|s| s.send(event.clone()).is_ok());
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
