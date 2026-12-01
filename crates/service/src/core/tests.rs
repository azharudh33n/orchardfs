//! State machine tests with fake disks, filesystems and OS.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::{mpsc, Mutex};

use orchardfs_vfs::{DirEntry, Metadata, NodeId, Result as VfsResult, SetAttributes, VolumeInfo};

use super::*;

/// What writable fake volumes were asked to do ("sync <id>", "unmount <id>").
type WriteLog = Arc<Mutex<Vec<String>>>;

struct FakeFs {
    uuid: Option<[u8; 16]>,
    /// Name in the write log.
    id: String,
    log: WriteLog,
}

impl FakeFs {
    fn new(uuid: u8) -> Self {
        Self {
            uuid: Some([uuid; 16]),
            id: String::new(),
            log: WriteLog::default(),
        }
    }
}

impl FilesystemMut for FakeFs {
    fn create_file(&self, _: NodeId, _: &str) -> VfsResult<DirEntry> {
        Err(orchardfs_vfs::Error::Unsupported("fake".into()))
    }
    fn create_dir(&self, _: NodeId, _: &str) -> VfsResult<DirEntry> {
        Err(orchardfs_vfs::Error::Unsupported("fake".into()))
    }
    fn write(&self, _: NodeId, _: u64, _: &[u8]) -> VfsResult<usize> {
        Err(orchardfs_vfs::Error::Unsupported("fake".into()))
    }
    fn set_len(&self, _: NodeId, _: u64) -> VfsResult<()> {
        Ok(())
    }
    fn remove(&self, _: NodeId, _: &str) -> VfsResult<()> {
        Ok(())
    }
    fn rename(&self, _: NodeId, _: &str, _: NodeId, _: &str, _: bool) -> VfsResult<()> {
        Ok(())
    }
    fn set_attributes(&self, _: NodeId, _: &SetAttributes) -> VfsResult<()> {
        Ok(())
    }
    fn sync(&self) -> VfsResult<()> {
        self.log.lock().unwrap().push(format!("sync {}", self.id));
        Ok(())
    }
    fn unmount(&self) -> VfsResult<()> {
        self.log
            .lock()
            .unwrap()
            .push(format!("unmount {}", self.id));
        Ok(())
    }
}

impl Filesystem for FakeFs {
    fn volume_info(&self) -> VolumeInfo {
        VolumeInfo {
            fs_type: FsType::Apfs,
            label: "fake".into(),
            uuid: self.uuid,
            total_bytes: 1,
            free_bytes: 0,
            block_size: 4096,
            case_sensitive: false,
        }
    }
    fn root(&self) -> NodeId {
        2
    }
    fn lookup(&self, _: NodeId, _: &str) -> VfsResult<Option<DirEntry>> {
        Ok(None)
    }
    fn read_dir(&self, _: NodeId) -> VfsResult<Vec<DirEntry>> {
        Ok(vec![])
    }
    fn metadata(&self, _: NodeId) -> VfsResult<Metadata> {
        Err(orchardfs_vfs::Error::NotFound)
    }
    fn read(&self, _: NodeId, _: u64, _: &mut [u8]) -> VfsResult<usize> {
        Ok(0)
    }
    fn read_link(&self, _: NodeId) -> VfsResult<String> {
        Err(orchardfs_vfs::Error::NotFound)
    }
    fn list_xattrs(&self, _: NodeId) -> VfsResult<Vec<String>> {
        Ok(vec![])
    }
    fn get_xattr(&self, _: NodeId, _: &str) -> VfsResult<Option<Vec<u8>>> {
        Ok(None)
    }
}

struct NullDevice;
impl BlockDevice for NullDevice {
    fn size(&self) -> u64 {
        1 << 20
    }
    fn read_exact_at(&self, _: u64, _: &mut [u8]) -> io::Result<()> {
        Ok(())
    }
}

type UnlockFn = fn() -> std::result::Result<Arc<dyn Filesystem>, UnlockError>;

/// What the fake OS saw. Shared with the test through `Rc`.
#[derive(Default)]
struct Os {
    /// Letters taken by other programs.
    used: BTreeSet<char>,
    /// letter -> (label, show_hidden, owner)
    mounted: BTreeMap<char, (String, bool, Option<String>)>,
    /// letter -> label, ours or foreign
    icons: BTreeMap<char, String>,
    /// Keys whose DefaultIcon is Orchard's icon.
    our_icons: BTreeSet<char>,
    icons_fail: bool,
    policy_denied: bool,
    write_policy_denied: bool,
    /// Letters mounted writable.
    writable: BTreeSet<char>,
    /// `open_writable` calls: (source, id suffix).
    opened: Vec<(DiskSource, String)>,
    /// `open_writable` fails with this.
    open_fails: Option<String>,
    /// `mount` fails.
    mount_fails: bool,
    /// `reopen_volume` calls (id suffixes).
    reopened: Vec<String>,
    /// Shared by every writable fake volume.
    log: WriteLog,
}

/// The unlock side of the fake OS (used from the unlock thread, so `Send`).
#[derive(Default)]
struct UnlockFake {
    result: Option<UnlockFn>,
    calls: Vec<(String, String)>,
}

#[derive(Clone, Default)]
struct FakePlatform(Rc<RefCell<Os>>, Arc<Mutex<UnlockFake>>);

/// Unmounts itself from the fake OS when dropped.
struct FakeMount(Rc<RefCell<Os>>, char, Option<Arc<dyn FilesystemMut>>);
impl Drop for FakeMount {
    fn drop(&mut self) {
        let mut os = self.0.borrow_mut();
        os.mounted.remove(&self.1);
        os.writable.remove(&self.1);
    }
}

impl Platform for FakePlatform {
    type Mount = FakeMount;

    /// Lowest first, like the real one.
    fn free_letters(&self) -> Vec<char> {
        let os = self.0.borrow();
        ('D'..='Z')
            .filter(|c| !os.used.contains(c) && !os.mounted.contains_key(c))
            .collect()
    }

    fn mount(
        &mut self,
        fs: MountFs,
        letter: char,
        label: &str,
        show_hidden: bool,
        owner: Option<&str>,
    ) -> std::result::Result<FakeMount, String> {
        let mut os = self.0.borrow_mut();
        if os.mount_fails {
            return Err("WinFsp mount failed".into());
        }
        assert!(!os.mounted.contains_key(&letter) && !os.used.contains(&letter));
        os.mounted.insert(
            letter,
            (label.to_string(), show_hidden, owner.map(str::to_string)),
        );
        let rw = match fs {
            MountFs::ReadOnly(_) => None,
            MountFs::Writable(rw) => {
                os.writable.insert(letter);
                Some(rw)
            }
        };
        Ok(FakeMount(self.0.clone(), letter, rw))
    }

    fn open_writable(
        &mut self,
        source: &DiskSource,
        id_suffix: &str,
    ) -> std::result::Result<Arc<dyn FilesystemMut>, String> {
        let mut os = self.0.borrow_mut();
        os.opened.push((source.clone(), id_suffix.to_string()));
        if let Some(e) = &os.open_fails {
            return Err(e.clone());
        }
        Ok(Arc::new(FakeFs {
            uuid: None,
            id: id_suffix.to_string(),
            log: os.log.clone(),
        }))
    }

    fn sync_mount(&self, mount: &FakeMount) -> std::result::Result<(), String> {
        match &mount.2 {
            Some(rw) => rw.sync().map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    fn close_mount(&mut self, mount: FakeMount) -> std::result::Result<(), String> {
        // As the real one: the drive letter goes first, then the volume
        // is closed.
        let rw = mount.2.clone();
        drop(mount);
        match rw {
            Some(rw) => rw.unmount().map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    fn reopen_volume(
        &self,
        _device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
    ) -> std::result::Result<Arc<dyn Filesystem>, String> {
        self.0.borrow_mut().reopened.push(id_suffix.to_string());
        Ok(Arc::new(FakeFs::new(1)))
    }

    fn removable_write_denied(&self) -> bool {
        self.0.borrow().write_policy_denied
    }

    fn drive_icon_exists(&self, letter: char) -> bool {
        self.0.borrow().icons.contains_key(&letter)
    }

    fn drive_icon_is_ours(&self, letter: char) -> bool {
        self.0.borrow().our_icons.contains(&letter)
    }

    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()> {
        let mut os = self.0.borrow_mut();
        if os.icons_fail {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        os.icons.insert(letter, label.to_string());
        os.our_icons.insert(letter);
        Ok(())
    }

    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()> {
        let mut os = self.0.borrow_mut();
        os.icons.remove(&letter);
        os.our_icons.remove(&letter);
        Ok(())
    }

    fn removable_storage_denied(&self) -> bool {
        self.0.borrow().policy_denied
    }

    fn unlocker(&self) -> Unlocker {
        let fake = self.1.clone();
        Arc::new(move |_device, id_suffix, password| {
            let mut f = fake.lock().unwrap();
            f.calls.push((id_suffix.to_string(), password.to_string()));
            match f.result {
                Some(r) => r(),
                None => Err(UnlockError::Failed("no unlock in this test".into())),
            }
        })
    }
}

fn readable(suffix: &str, name: &str, uuid: u8) -> OpenedVolume {
    OpenedVolume {
        id_suffix: suffix.into(),
        name: name.into(),
        fs_type: FsType::Apfs,
        size: 100,
        free: 10,
        encrypted: false,
        fs: Some(Arc::new(FakeFs::new(uuid))),
        unavailable_reason: None,
        write_refusal: None,
    }
}

fn encrypted(suffix: &str) -> OpenedVolume {
    OpenedVolume {
        id_suffix: suffix.into(),
        name: "Secret".into(),
        fs_type: FsType::Apfs,
        size: 100,
        free: 10,
        encrypted: true,
        fs: None,
        unavailable_reason: Some(orchardfs_engine::LOCKED_REASON.into()),
        write_refusal: Some(orchardfs_engine::APFS_WRITE_REFUSAL.into()),
    }
}

fn broken(suffix: &str) -> OpenedVolume {
    OpenedVolume {
        id_suffix: suffix.into(),
        name: "Broken".into(),
        fs_type: FsType::HfsPlus,
        size: 100,
        free: 0,
        encrypted: false,
        fs: None,
        unavailable_reason: Some("corrupt".into()),
        write_refusal: Some("the volume can't be read".into()),
    }
}

fn disk(id: &str, volumes: Vec<OpenedVolume>) -> NewDisk {
    NewDisk {
        id: id.into(),
        number: Some(3),
        interface: Some(format!(r"\\?\usbstor#{id}")),
        device_instance_id: Some(format!(r"USBSTOR\DISK&VEN_ACME\{id}")),
        model: "ACME".into(),
        size: 1 << 20,
        removable: true,
        image: None,
        device: Arc::new(NullDevice),
        volumes,
    }
}

fn user(sid: &str) -> Caller {
    Caller {
        sid: sid.into(),
        admin: false,
    }
}

fn alice() -> Caller {
    user("S-1-5-21-1-2-3-1001")
}

fn bob() -> Caller {
    user("S-1-5-21-1-2-3-1002")
}

fn admin() -> Caller {
    Caller {
        sid: "S-1-5-21-1-2-3-500".into(),
        admin: true,
    }
}

struct Fixture {
    os: FakePlatform,
    store: Store,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("orchard-service-core-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            os: FakePlatform::default(),
            store: Store::new(dir),
        }
    }

    fn core(&self) -> Core<FakePlatform> {
        Core::new(self.os.clone(), self.store.clone())
    }

    fn os(&self) -> std::cell::RefMut<'_, Os> {
        self.os.0.borrow_mut()
    }

    fn unlock(&self) -> std::sync::MutexGuard<'_, UnlockFake> {
        self.os.1.lock().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.store.dir());
    }
}

fn states(core: &Core<FakePlatform>) -> Vec<(String, VolumeState)> {
    core.disks()
        .into_iter()
        .flat_map(|d| d.volumes)
        .map(|v| (v.id, v.state))
        .collect()
}

#[test]
fn arrival_auto_mounts_readable_volumes_only() {
    let fx = Fixture::new("arrival");
    fx.os().used.insert('D');
    let mut core = fx.core();
    let (tx, rx) = mpsc::sync_channel(100);
    core.subscribe(tx);

    let added = core.add_disk(
        disk(
            "disk3",
            vec![
                readable("p1/v0", "Mac SSD", 1),
                encrypted("p1/v1"),
                broken("p2"),
                readable("p3", "Old Mac", 2),
            ],
        ),
        true,
    );
    assert!(added);
    assert_eq!(
        states(&core),
        [
            ("disk3/p1/v0".into(), VolumeState::Mounted { letter: 'E' }),
            ("disk3/p1/v1".into(), VolumeState::Locked),
            (
                "disk3/p2".into(),
                VolumeState::Unavailable {
                    reason: "corrupt".into()
                }
            ),
            ("disk3/p3".into(), VolumeState::Mounted { letter: 'F' }),
        ]
    );
    let os = fx.os();
    assert_eq!(os.mounted[&'E'], ("Mac SSD".into(), false, None));
    assert_eq!(os.icons[&'E'], "Mac SSD");
    assert_eq!(os.icons[&'F'], "Old Mac");
    drop(os);
    let st = fx.store.load_state();
    assert_eq!(st.drive_icons, BTreeSet::from(['E', 'F']));
    assert_eq!(st.letters.len(), 2);

    let events: Vec<Event> = rx.try_iter().collect();
    let mounted: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::Mounted { volume_id, letter } => Some((volume_id.as_str(), *letter)),
            _ => None,
        })
        .collect();
    assert_eq!(mounted, [("disk3/p1/v0", 'E'), ("disk3/p3", 'F')]);
    match events.last() {
        Some(Event::DisksChanged { disks }) => assert_eq!(disks.len(), 1),
        other => panic!("last event {other:?}"),
    }
}

#[test]
fn disk_without_volumes_or_duplicate_is_ignored() {
    let fx = Fixture::new("empty");
    let mut core = fx.core();
    assert!(!core.add_disk(disk("disk4", vec![]), true));
    assert!(core.disks().is_empty());
    assert!(core.add_disk(disk("disk4", vec![readable("p1", "A", 1)]), true));
    assert!(!core.add_disk(disk("disk4", vec![readable("p1", "A", 1)]), true));
    assert_eq!(core.disks().len(), 1);
    assert_eq!(
        core.disks()[0].device_instance_id.as_deref(),
        Some(r"USBSTOR\DISK&VEN_ACME\disk4")
    );
    assert_eq!(fx.os().mounted.len(), 1);
}

#[test]
fn auto_mount_off_mounts_nothing_and_setting_persists() {
    let fx = Fixture::new("noauto");
    let mut core = fx.core();
    let off = Settings {
        auto_mount: false,
        notify_on_mount: true,
        show_hidden_files: true,
        allow_writing: false,
    };
    assert_eq!(
        core.handle(
            Request::SetSettings {
                settings: off.clone()
            },
            &alice()
        ),
        Response::Ok
    );
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Unmounted);

    // A new Core (service restart) reads the saved settings.
    let mut core = fx.core();
    assert_eq!(
        core.handle(Request::GetSettings, &alice()),
        Response::Settings { settings: off }
    );
    // show_hidden_files reaches the mount.
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(
        core.handle(
            Request::Mount {
                volume_id: "disk3/p1".into(),
                letter: Some('m'),
                writable: false,
            },
            &alice()
        ),
        Response::Ok
    );
    assert_eq!(fx.os().mounted[&'M'], ("A".into(), true, None));
}

#[test]
fn removal_unmounts_and_cleans_up() {
    let fx = Fixture::new("removal");
    let mut core = fx.core();
    let d = disk(
        "disk3",
        vec![readable("p1", "A", 1), readable("p2", "B", 2)],
    );
    let device = d.device.clone();
    core.add_disk(d, true);
    assert_eq!(fx.os().mounted.len(), 2);
    let (tx, rx) = mpsc::sync_channel(100);
    core.subscribe(tx);

    assert_eq!(
        core.disk_by_interface(r"\\?\USBSTOR#DISK3"),
        Some("disk3".into())
    );
    let removed = core.remove_disk("disk3").unwrap();
    assert_eq!(removed.number, Some(3));
    assert!(core.disks().is_empty());
    assert!(fx.os().mounted.is_empty());
    assert!(fx.os().icons.is_empty());
    assert!(fx.store.load_state().drive_icons.is_empty());
    // The core holds no reference to the device any more.
    assert_eq!(Arc::strong_count(&device), 1);

    let unmounted = rx
        .try_iter()
        .filter(|e| matches!(e, Event::Unmounted { .. }))
        .count();
    assert_eq!(unmounted, 2);
    assert!(core.remove_disk("disk3").is_none());
}

#[test]
fn shutdown_unmounts_everything() {
    let fx = Fixture::new("shutdown");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    core.add_disk(disk("img0", vec![readable("p1", "B", 2)]), true);
    assert_eq!(fx.os().mounted.len(), 2);
    core.shutdown();
    assert!(fx.os().mounted.is_empty());
    assert!(fx.os().icons.is_empty());
    assert!(core.disks().is_empty());
}

#[test]
fn letter_selection() {
    let free = ['E', 'F', 'M'];
    assert_eq!(pick_letter(None, None, &free), Ok('E'));
    assert_eq!(pick_letter(None, Some('M'), &free), Ok('M'));
    assert_eq!(pick_letter(None, Some('Q'), &free), Ok('E'));
    assert_eq!(pick_letter(Some('f'), Some('M'), &free), Ok('F'));
    assert!(pick_letter(Some('C'), None, &free).is_err());
    assert!(pick_letter(Some('1'), None, &free).is_err());
    assert!(pick_letter(None, None, &[]).is_err());
}

#[test]
fn letters_are_chosen_low_first_skipping_mapped_letters() {
    // D: and E: are mapped network drives of some signed-in user; the
    // platform reports them as used.
    let fx = Fixture::new("lowfirst");
    fx.os().used.extend(['D', 'E']);
    let mut core = fx.core();
    core.add_disk(
        disk(
            "disk3",
            vec![readable("p1", "A", 1), readable("p2", "B", 2)],
        ),
        true,
    );
    let letters: Vec<_> = states(&core).into_iter().map(|(_, s)| s).collect();
    assert_eq!(
        letters,
        [
            VolumeState::Mounted { letter: 'F' },
            VolumeState::Mounted { letter: 'G' }
        ]
    );
    // An explicitly requested mapped letter is refused.
    core.unmount("disk3/p1", &alice()).unwrap();
    assert!(core
        .mount("disk3/p1", Some('D'), Some(&alice()), false)
        .is_err());
}

#[test]
fn volume_gets_its_previous_letter_back() {
    let fx = Fixture::new("stable");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 7)]), false);
    core.mount("disk3/p1", Some('Q'), None, false).unwrap();
    core.remove_disk("disk3");

    // Next arrival (even after a restart) prefers Q over the lowest letter.
    let mut core = fx.core();
    core.add_disk(disk("disk5", vec![readable("p1", "A", 7)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'Q' });

    // Q taken by someone else: fall back to the lowest free letter.
    core.remove_disk("disk5");
    fx.os().used.insert('Q');
    core.add_disk(disk("disk5", vec![readable("p1", "A", 7)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'D' });
}

#[test]
fn foreign_drive_icons_are_never_touched() {
    let fx = Fixture::new("foreign");
    fx.os().icons.insert('D', "someone else".into());
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'D' });
    assert_eq!(fx.os().icons[&'D'], "someone else");
    core.unmount("disk3/p1", &alice()).unwrap();
    assert_eq!(fx.os().icons[&'D'], "someone else");
    assert!(fx.store.load_state().drive_icons.is_empty());
}

#[test]
fn leftover_drive_icons_are_cleaned_at_start() {
    let fx = Fixture::new("leftover");
    let mut st = State::default();
    st.drive_icons.insert('O');
    fx.store.save_state(&st).unwrap();
    {
        let mut os = fx.os();
        os.icons.insert('O', "stale".into());
        os.our_icons.insert('O');
        os.icons.insert('P', "not ours".into());
    }
    let _core = fx.core();
    assert_eq!(fx.os().icons.keys().copied().collect::<Vec<_>>(), ['P']);
    assert!(fx.store.load_state().drive_icons.is_empty());
}

#[test]
fn tampered_state_cannot_delete_foreign_drive_icons() {
    // state.json claims Orchard created keys it did not create (written by
    // an attacker, or left from an old install): only keys whose
    // DefaultIcon is Orchard's own icon may be deleted.
    let fx = Fixture::new("tampered");
    let mut st = State::default();
    st.drive_icons.extend(['C', 'P', 'Q', '?']);
    fx.store.save_state(&st).unwrap();
    {
        let mut os = fx.os();
        os.icons.insert('C', "Windows".into());
        os.icons.insert('P', "Contoso VPN".into());
        os.icons.insert('Q', "ours, stale".into());
        os.our_icons.insert('Q');
    }
    let mut core = fx.core();
    assert_eq!(
        fx.os().icons.keys().copied().collect::<Vec<_>>(),
        ['C', 'P'],
        "foreign keys kept, our stale key removed"
    );
    assert!(fx.store.load_state().drive_icons.is_empty());

    // Mounting at a letter whose key is foreign leaves it alone, and so
    // does unmounting, even with the letter recorded in state.json.
    fx.os().icons.insert('D', "foreign".into());
    let mut st = fx.store.load_state();
    st.drive_icons.insert('D');
    fx.store.save_state(&st).unwrap();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    core.unmount("disk3/p1", &alice()).unwrap();
    assert_eq!(fx.os().icons[&'D'], "foreign");
}

#[test]
fn failed_drive_icon_is_not_recorded() {
    let fx = Fixture::new("iconfail");
    fx.os().icons_fail = true;
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'D' });
    assert!(fx.store.load_state().drive_icons.is_empty());
}

#[test]
fn mount_errors() {
    let fx = Fixture::new("errors");
    let mut core = fx.core();
    core.add_disk(
        disk(
            "disk3",
            vec![readable("p1", "A", 1), encrypted("p2"), broken("p3")],
        ),
        true,
    );
    let err = |r: Response| match r {
        Response::Error { message } => message,
        other => panic!("expected an error, got {other:?}"),
    };
    let mount = |id: &str| Request::Mount {
        volume_id: id.into(),
        letter: None,
        writable: false,
    };
    assert!(err(core.handle(mount("disk3/p1"), &alice())).contains("already mounted at D:"));
    assert!(err(core.handle(mount("disk3/p2"), &alice())).contains("unlock"));
    assert_eq!(err(core.handle(mount("disk3/p3"), &alice())), "corrupt");
    assert!(err(core.handle(mount("nope"), &alice())).contains("no volume"));
    assert!(err(core.handle(
        Request::Unmount {
            volume_id: "disk3/p2".into()
        },
        &alice()
    ))
    .contains("not mounted"));
}

#[test]
fn unlock_paths() {
    let fx = Fixture::new("unlock");
    let mut core = fx.core();
    core.add_disk(
        disk("disk3", vec![encrypted("p1/v1"), readable("p2", "A", 1)]),
        true,
    );
    let unlock = |id: &str| Request::Unlock {
        volume_id: id.into(),
        password: "hunter2".into(),
        letter: Some('K'),
    };

    assert_eq!(
        core.handle(unlock("disk3/p1/v1"), &alice()),
        Response::Error {
            message: "no unlock in this test".into()
        }
    );
    assert_eq!(
        fx.unlock().calls,
        [("p1/v1".to_string(), "hunter2".to_string())]
    );

    fx.unlock().result = Some(|| Err(UnlockError::WrongPassword));
    assert_eq!(
        core.handle(unlock("disk3/p1/v1"), &alice()),
        Response::WrongPassword
    );
    assert_eq!(states(&core)[0].1, VolumeState::Locked);

    fx.unlock().result = Some(|| {
        Ok(Arc::new(FakeFs {
            uuid: None,
            id: String::new(),
            log: WriteLog::default(),
        }))
    });
    assert_eq!(core.handle(unlock("disk3/p1/v1"), &alice()), Response::Ok);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'K' });

    // Only locked volumes can be unlocked.
    assert!(matches!(
        core.handle(unlock("disk3/p2"), &alice()),
        Response::Error { .. }
    ));
}

#[test]
fn unlocked_volume_is_owner_only_and_relocks_on_unmount() {
    let fx = Fixture::new("owner");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![encrypted("p1/v1")]), true);
    fx.unlock().result = Some(|| {
        Ok(Arc::new(FakeFs {
            uuid: None,
            id: String::new(),
            log: WriteLog::default(),
        }))
    });
    let unlock = Request::Unlock {
        volume_id: "disk3/p1/v1".into(),
        password: "pw".into(),
        letter: Some('K'),
    };
    assert_eq!(core.handle(unlock.clone(), &alice()), Response::Ok);
    // Mounted with Alice as the only (non-admin) user who can read it.
    assert_eq!(
        fx.os().mounted[&'K'].2.as_deref(),
        Some(alice().sid.as_str())
    );

    // Bob may not unmount it; Alice may.
    let unmount = Request::Unmount {
        volume_id: "disk3/p1/v1".into(),
    };
    match core.handle(unmount.clone(), &bob()) {
        Response::Error { message } => assert!(message.contains("another user"), "{message}"),
        other => panic!("{other:?}"),
    }
    assert!(fx.os().mounted.contains_key(&'K'));
    assert_eq!(core.handle(unmount.clone(), &alice()), Response::Ok);

    // Unmounted: locked again, nobody can mount it without the password.
    assert_eq!(states(&core)[0].1, VolumeState::Locked);
    let mount = Request::Mount {
        volume_id: "disk3/p1/v1".into(),
        letter: None,
        writable: false,
    };
    assert!(matches!(core.handle(mount, &bob()), Response::Error { .. }));
    assert!(fx.os().mounted.is_empty());

    // An administrator may unmount another user's volume.
    assert_eq!(core.handle(unlock, &bob()), Response::Ok);
    assert_eq!(fx.os().mounted[&'K'].2.as_deref(), Some(bob().sid.as_str()));
    assert_eq!(core.handle(unmount, &admin()), Response::Ok);
    assert_eq!(states(&core)[0].1, VolumeState::Locked);
}

#[test]
fn failed_mount_after_unlock_relocks() {
    let fx = Fixture::new("unlockfail");
    fx.os().used.insert('K');
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![encrypted("p1/v1")]), true);
    fx.unlock().result = Some(|| {
        Ok(Arc::new(FakeFs {
            uuid: None,
            id: String::new(),
            log: WriteLog::default(),
        }))
    });
    let resp = core.handle(
        Request::Unlock {
            volume_id: "disk3/p1/v1".into(),
            password: "pw".into(),
            letter: Some('K'),
        },
        &alice(),
    );
    assert!(matches!(resp, Response::Error { .. }), "{resp:?}");
    assert_eq!(states(&core)[0].1, VolumeState::Locked);
}

#[test]
fn one_unlock_at_a_time_and_stale_results_are_dropped() {
    let fx = Fixture::new("unlockjob");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![encrypted("p1/v1")]), true);
    let job = core.begin_unlock("disk3/p1/v1").ok().unwrap();
    assert!(matches!(
        core.begin_unlock("disk3/p1/v1"),
        Err(Response::Error { .. })
    ));
    // The disk is replaced while the password is checked.
    core.remove_disk("disk3");
    core.add_disk(disk("disk3", vec![encrypted("p1/v1")]), true);
    let fs: Arc<dyn Filesystem> = Arc::new(FakeFs {
        uuid: None,
        id: String::new(),
        log: WriteLog::default(),
    });
    let resp = core.finish_unlock(job, Ok(fs), None, &alice());
    assert!(matches!(resp, Response::Error { .. }), "{resp:?}");
    assert_eq!(states(&core)[0].1, VolumeState::Locked);
    assert!(fx.os().mounted.is_empty());
}

#[test]
fn removable_storage_policy_blocks_physical_disks() {
    let fx = Fixture::new("policy");
    fx.os().policy_denied = true;
    let mut core = fx.core();
    core.add_disk(
        disk("disk3", vec![readable("p1", "A", 1), encrypted("p2")]),
        true,
    );
    let blocked = VolumeState::Unavailable {
        reason: POLICY_REASON.into(),
    };
    assert_eq!(
        states(&core),
        [
            ("disk3/p1".into(), blocked.clone()),
            ("disk3/p2".into(), blocked)
        ]
    );
    assert!(fx.os().mounted.is_empty());
    assert_eq!(
        core.mount("disk3/p1", None, Some(&alice()), false),
        Err(POLICY_REASON.into())
    );
    assert!(core.begin_unlock("disk3/p2").is_err());

    // Policy set after arrival: manual mount refused too.
    fx.os().policy_denied = false;
    core.add_disk(disk("disk4", vec![readable("p1", "B", 2)]), false);
    fx.os().policy_denied = true;
    assert_eq!(
        core.mount("disk4/p1", None, Some(&alice()), false),
        Err(POLICY_REASON.into())
    );

    // Image files (no disk number) are not removable storage.
    let mut img = disk("img0", vec![readable("p1", "C", 3)]);
    img.number = None;
    core.add_disk(img, true);
    assert_eq!(fx.os().mounted.len(), 1);
}

#[test]
fn auto_mount_is_capped_per_disk_and_keeps_letters_free() {
    let fx = Fixture::new("cap");
    let mut core = fx.core();
    let many: Vec<OpenedVolume> = (0..20)
        .map(|i| readable(&format!("p{i}"), "V", i as u8))
        .collect();
    core.add_disk(disk("disk3", many), true);
    assert_eq!(fx.os().mounted.len(), MAX_AUTO_MOUNTS_PER_DISK);

    // Only 4 letters left: two more are mounted, two stay free.
    let fx = Fixture::new("cap2");
    fx.os().used.extend('D'..='V');
    let mut core = fx.core();
    let many: Vec<OpenedVolume> = (0..5)
        .map(|i| readable(&format!("p{i}"), "V", i as u8))
        .collect();
    core.add_disk(disk("disk3", many), true);
    assert_eq!(fx.os().mounted.len(), 2);
    assert_eq!(core.platform.free_letters().len(), KEEP_FREE_LETTERS);
}

#[test]
fn slow_subscriber_is_dropped() {
    let fx = Fixture::new("slow");
    let mut core = fx.core();
    let (tx, rx) = mpsc::sync_channel(2);
    core.subscribe(tx);
    for i in 0..5 {
        core.add_disk(
            disk(&format!("img{i}"), vec![readable("p1", "A", i)]),
            false,
        );
    }
    // Two events fit, then the subscriber is dropped: the channel ends.
    assert_eq!(rx.try_iter().count(), 2);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
}

#[test]
fn passwords_never_reach_the_log() {
    let req = Request::Unlock {
        volume_id: "disk3/p1/v1".into(),
        password: "hunter2".into(),
        letter: None,
    };
    let s = request_summary(&req);
    assert!(!s.contains("hunter2"), "{s}");
    assert!(s.contains("disk3/p1/v1"));
}

#[test]
fn disk_strings_are_escaped_for_the_log() {
    assert_eq!(log_safe("Mac SSD"), "Mac SSD");
    assert_eq!(log_safe("caf\u{e9}"), "caf\u{e9}");
    let forged = log_safe("x\n2026-12-01 INFO mounted\r\u{1b}[31m");
    assert!(!forged.chars().any(char::is_control), "{forged}");
    assert!(forged.contains("\\u{a}"));
    let bidi = log_safe("invoice\u{202e}fdp.exe");
    assert!(!bidi.contains('\u{202e}'), "{bidi}");
}

#[test]
fn encrypted_volume_that_cannot_be_unlocked_is_unavailable() {
    let fx = Fixture::new("hwenc");
    let mut core = fx.core();
    let mut v = encrypted("p1/v0");
    v.unavailable_reason = Some("hardware encryption is not supported".into());
    core.add_disk(disk("disk3", vec![v]), true);
    assert_eq!(
        states(&core)[0].1,
        VolumeState::Unavailable {
            reason: "hardware encryption is not supported".into()
        }
    );
}

mod writing;
