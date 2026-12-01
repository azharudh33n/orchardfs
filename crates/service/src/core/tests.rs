//! State machine tests with fake disks, filesystems and OS.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::mpsc;

use orchardfs_vfs::{DirEntry, Metadata, NodeId, Result as VfsResult, VolumeInfo};

use super::*;

struct FakeFs {
    uuid: Option<[u8; 16]>,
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
    /// letter -> (label, show_hidden)
    mounted: BTreeMap<char, (String, bool)>,
    /// letter -> label, ours or foreign
    icons: BTreeMap<char, String>,
    icons_fail: bool,
    unlock: Option<UnlockFn>,
    unlock_calls: Vec<(String, String)>,
}

#[derive(Clone, Default)]
struct FakePlatform(Rc<RefCell<Os>>);

/// Unmounts itself from the fake OS when dropped.
struct FakeMount(Rc<RefCell<Os>>, char);
impl Drop for FakeMount {
    fn drop(&mut self) {
        self.0.borrow_mut().mounted.remove(&self.1);
    }
}

impl Platform for FakePlatform {
    type Mount = FakeMount;

    fn free_letters(&self) -> Vec<char> {
        let os = self.0.borrow();
        ('C'..='Z')
            .rev()
            .filter(|c| !os.used.contains(c) && !os.mounted.contains_key(c))
            .collect()
    }

    fn mount(
        &mut self,
        _fs: Arc<dyn Filesystem>,
        letter: char,
        label: &str,
        show_hidden: bool,
    ) -> std::result::Result<FakeMount, String> {
        let mut os = self.0.borrow_mut();
        assert!(!os.mounted.contains_key(&letter) && !os.used.contains(&letter));
        os.mounted.insert(letter, (label.to_string(), show_hidden));
        Ok(FakeMount(self.0.clone(), letter))
    }

    fn drive_icon_exists(&self, letter: char) -> bool {
        self.0.borrow().icons.contains_key(&letter)
    }

    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()> {
        let mut os = self.0.borrow_mut();
        if os.icons_fail {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        os.icons.insert(letter, label.to_string());
        Ok(())
    }

    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()> {
        self.0.borrow_mut().icons.remove(&letter);
        Ok(())
    }

    fn unlock(
        &self,
        _device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
        password: &str,
    ) -> std::result::Result<Arc<dyn Filesystem>, UnlockError> {
        let mut os = self.0.borrow_mut();
        os.unlock_calls
            .push((id_suffix.to_string(), password.to_string()));
        match os.unlock {
            Some(f) => f(),
            None => Err(UnlockError::Failed("no unlock in this test".into())),
        }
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
        fs: Some(Arc::new(FakeFs {
            uuid: Some([uuid; 16]),
        })),
        unavailable_reason: None,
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
    }
}

fn disk(id: &str, volumes: Vec<OpenedVolume>) -> NewDisk {
    NewDisk {
        id: id.into(),
        number: Some(3),
        interface: Some(format!(r"\\?\usbstor#{id}")),
        model: "ACME".into(),
        size: 1 << 20,
        removable: true,
        device: Arc::new(NullDevice),
        volumes,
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
    fx.os().used.insert('Z');
    let mut core = fx.core();
    let (tx, rx) = mpsc::channel();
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
            ("disk3/p1/v0".into(), VolumeState::Mounted { letter: 'Y' }),
            ("disk3/p1/v1".into(), VolumeState::Locked),
            (
                "disk3/p2".into(),
                VolumeState::Unavailable {
                    reason: "corrupt".into()
                }
            ),
            ("disk3/p3".into(), VolumeState::Mounted { letter: 'X' }),
        ]
    );
    let os = fx.os();
    assert_eq!(os.mounted[&'Y'], ("Mac SSD".into(), false));
    assert_eq!(os.icons[&'Y'], "Mac SSD");
    assert_eq!(os.icons[&'X'], "Old Mac");
    drop(os);
    let st = fx.store.load_state();
    assert_eq!(st.drive_icons, BTreeSet::from(['X', 'Y']));
    assert_eq!(st.letters.len(), 2);

    let events: Vec<Event> = rx.try_iter().collect();
    let mounted: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::Mounted { volume_id, letter } => Some((volume_id.as_str(), *letter)),
            _ => None,
        })
        .collect();
    assert_eq!(mounted, [("disk3/p1/v0", 'Y'), ("disk3/p3", 'X')]);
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
    };
    assert_eq!(
        core.handle(Request::SetSettings {
            settings: off.clone()
        }),
        Response::Ok
    );
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Unmounted);

    // A new Core (service restart) reads the saved settings.
    let mut core = fx.core();
    assert_eq!(
        core.handle(Request::GetSettings),
        Response::Settings { settings: off }
    );
    // show_hidden_files reaches the mount.
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(
        core.handle(Request::Mount {
            volume_id: "disk3/p1".into(),
            letter: Some('m'),
        }),
        Response::Ok
    );
    assert_eq!(fx.os().mounted[&'M'], ("A".into(), true));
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
    let (tx, rx) = mpsc::channel();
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
    let free = ['Z', 'Y', 'M'];
    assert_eq!(pick_letter(None, None, &free), Ok('Z'));
    assert_eq!(pick_letter(None, Some('M'), &free), Ok('M'));
    assert_eq!(pick_letter(None, Some('Q'), &free), Ok('Z'));
    assert_eq!(pick_letter(Some('y'), Some('M'), &free), Ok('Y'));
    assert!(pick_letter(Some('C'), None, &free).is_err());
    assert!(pick_letter(Some('1'), None, &free).is_err());
    assert!(pick_letter(None, None, &[]).is_err());
}

#[test]
fn volume_gets_its_previous_letter_back() {
    let fx = Fixture::new("stable");
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 7)]), false);
    core.mount("disk3/p1", Some('Q')).unwrap();
    core.remove_disk("disk3");

    // Next arrival (even after a restart) prefers Q over the highest letter.
    let mut core = fx.core();
    core.add_disk(disk("disk5", vec![readable("p1", "A", 7)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'Q' });

    // Q taken by someone else: fall back to the highest free letter.
    core.remove_disk("disk5");
    fx.os().used.insert('Q');
    core.add_disk(disk("disk5", vec![readable("p1", "A", 7)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'Z' });
}

#[test]
fn foreign_drive_icons_are_never_touched() {
    let fx = Fixture::new("foreign");
    fx.os().icons.insert('Z', "someone else".into());
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'Z' });
    assert_eq!(fx.os().icons[&'Z'], "someone else");
    core.unmount("disk3/p1").unwrap();
    assert_eq!(fx.os().icons[&'Z'], "someone else");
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
        os.icons.insert('P', "not ours".into());
    }
    let _core = fx.core();
    assert_eq!(fx.os().icons.keys().copied().collect::<Vec<_>>(), ['P']);
    assert!(fx.store.load_state().drive_icons.is_empty());
}

#[test]
fn failed_drive_icon_is_not_recorded() {
    let fx = Fixture::new("iconfail");
    fx.os().icons_fail = true;
    let mut core = fx.core();
    core.add_disk(disk("disk3", vec![readable("p1", "A", 1)]), true);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'Z' });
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
    };
    assert!(err(core.handle(mount("disk3/p1"))).contains("already mounted at Z:"));
    assert!(err(core.handle(mount("disk3/p2"))).contains("unlock"));
    assert_eq!(err(core.handle(mount("disk3/p3"))), "corrupt");
    assert!(err(core.handle(mount("nope"))).contains("no volume"));
    assert!(err(core.handle(Request::Unmount {
        volume_id: "disk3/p2".into()
    }))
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
        core.handle(unlock("disk3/p1/v1")),
        Response::Error {
            message: "no unlock in this test".into()
        }
    );
    assert_eq!(
        fx.os().unlock_calls,
        [("p1/v1".to_string(), "hunter2".to_string())]
    );

    fx.os().unlock = Some(|| Err(UnlockError::WrongPassword));
    assert_eq!(core.handle(unlock("disk3/p1/v1")), Response::WrongPassword);
    assert_eq!(states(&core)[0].1, VolumeState::Locked);

    fx.os().unlock = Some(|| Ok(Arc::new(FakeFs { uuid: None })));
    assert_eq!(core.handle(unlock("disk3/p1/v1")), Response::Ok);
    assert_eq!(states(&core)[0].1, VolumeState::Mounted { letter: 'K' });

    // Only locked volumes can be unlocked.
    assert!(matches!(
        core.handle(unlock("disk3/p2")),
        Response::Error { .. }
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
