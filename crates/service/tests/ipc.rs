//! IPC integration test: the real pipe server and worker on a test pipe
//! name, with real fixture images as disks and a fake mount layer (no
//! WinFsp, no administrator rights).

#![cfg(windows)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use orchardfs_ipc::{
    read_message, write_message, Disk, Event, Request, Response, Settings, VolumeState, MAX_LINE,
    PROTOCOL_VERSION,
};
use orchardfs_service::core::{
    Core, DiskSource, MountFs, Platform, UnlockError, Unlocker, WRITING_OFF_REASON,
};
use orchardfs_service::store::Store;
use orchardfs_service::worker::{self, Command, WorkerConfig};
use orchardfs_service::{ipc_server, unlock};
use orchardfs_vfs::{BlockDevice, Filesystem, FilesystemMut};

const PASSWORD: &str = "orchard-test-password";

/// Mounts nothing; hands out letters from D up. Unlock is the real one,
/// after `unlock_delay`.
#[derive(Default)]
struct FakePlatform {
    used: Vec<char>,
    unlock_delay: Duration,
}

struct FakeMount;

impl Platform for FakePlatform {
    type Mount = FakeMount;
    fn free_letters(&self) -> Vec<char> {
        ('D'..='Z').filter(|c| !self.used.contains(c)).collect()
    }
    fn mount(
        &mut self,
        _fs: MountFs,
        letter: char,
        _label: &str,
        _show_hidden: bool,
        _owner: Option<&str>,
    ) -> Result<FakeMount, String> {
        self.used.push(letter);
        Ok(FakeMount)
    }
    fn drive_icon_exists(&self, _: char) -> bool {
        false
    }
    fn drive_icon_is_ours(&self, _: char) -> bool {
        false
    }
    fn removable_storage_denied(&self) -> bool {
        false
    }
    fn removable_write_denied(&self) -> bool {
        false
    }
    fn open_writable(&mut self, _: &DiskSource, _: &str) -> Result<Arc<dyn FilesystemMut>, String> {
        Err("not in this test".into())
    }
    fn sync_mount(&self, _: &FakeMount) -> Result<(), String> {
        Ok(())
    }
    fn close_mount(&mut self, _: FakeMount) -> Result<(), String> {
        Ok(())
    }
    fn reopen_volume(
        &self,
        _: &Arc<dyn BlockDevice>,
        _: &str,
    ) -> Result<Arc<dyn Filesystem>, String> {
        Err("not in this test".into())
    }
    fn set_drive_icon(&mut self, _: char, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn clear_drive_icon(&mut self, _: char) -> io::Result<()> {
        Ok(())
    }
    fn unlocker(&self) -> Unlocker {
        let delay = self.unlock_delay;
        Arc::new(
            move |device: &Arc<dyn BlockDevice>,
                  id_suffix: &str,
                  password: &str|
                  -> Result<Arc<dyn Filesystem>, UnlockError> {
                thread::sleep(delay);
                unlock::open_encrypted(device, id_suffix, password)
            },
        )
    }
}

fn fixture(dir: &Path, name: &str) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(format!("{name}.img.gz"));
    let out = dir.join(format!("{name}.img"));
    let mut gz = flate2::read::GzDecoder::new(File::open(&src).unwrap());
    io::copy(&mut gz, &mut File::create(&out).unwrap()).unwrap();
    out
}

struct Client {
    reader: BufReader<File>,
}

impl Client {
    fn connect(pipe: &str) -> Self {
        for _ in 0..100 {
            match OpenOptions::new().read(true).write(true).open(pipe) {
                Ok(f) => {
                    return Self {
                        reader: BufReader::new(f),
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
        panic!("cannot connect to {pipe}");
    }

    fn call(&mut self, req: &Request) -> Response {
        write_message(self.reader.get_mut(), req).unwrap();
        self.read().expect("connection closed")
    }

    fn read<T: serde::de::DeserializeOwned>(&mut self) -> Option<T> {
        read_message(&mut self.reader).unwrap()
    }
}

/// Read events until one matches.
fn wait_for(sub: &mut Client, pred: impl Fn(&Event) -> bool) -> Event {
    loop {
        let ev: Event = sub.read().expect("event stream closed");
        if pred(&ev) {
            return ev;
        }
    }
}

fn volumes(disks: &[Disk]) -> Vec<(String, VolumeState)> {
    disks
        .iter()
        .flat_map(|d| &d.volumes)
        .map(|v| (v.id.clone(), v.state.clone()))
        .collect()
}

#[test]
fn ipc_round_trips() {
    let dir = std::env::temp_dir().join(format!("orchard-service-ipc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let images = vec![
        fixture(&dir, "hfsplus-basic"),
        fixture(&dir, "apfs-encrypted"),
    ];
    let pipe = format!(r"\\.\pipe\orchard-service-test-{}", std::process::id());
    let store = Store::new(dir.join("data"));

    let (tx, rx) = mpsc::channel();
    let server = ipc_server::start(&pipe, tx.clone()).unwrap();
    // A second server on the same name must fail (FILE_FLAG_FIRST_PIPE_INSTANCE).
    assert!(ipc_server::start(&pipe, tx.clone()).is_err());
    let store2 = store.clone();
    let worker = worker::spawn(
        move || Core::new(FakePlatform::default(), store2),
        WorkerConfig {
            physical: false,
            images,
        },
        tx.clone(),
        rx,
    );

    // Subscriber first, as the app does.
    let mut sub = Client::connect(&pipe);
    assert!(matches!(
        sub.call(&Request::Hello {
            protocol: PROTOCOL_VERSION
        }),
        Response::Hello {
            protocol: PROTOCOL_VERSION,
            ..
        }
    ));
    assert_eq!(sub.call(&Request::Subscribe), Response::Subscribed);

    let mut c = Client::connect(&pipe);
    match c.call(&Request::Hello {
        protocol: PROTOCOL_VERSION,
    }) {
        Response::Hello {
            protocol,
            service_version,
        } => {
            assert_eq!(protocol, PROTOCOL_VERSION);
            assert_eq!(service_version, env!("CARGO_PKG_VERSION"));
        }
        other => panic!("{other:?}"),
    }

    // ListDisks: HFS+ image auto-mounted, encrypted APFS volume locked.
    let disks = match c.call(&Request::ListDisks) {
        Response::Disks { disks } => disks,
        other => panic!("{other:?}"),
    };
    assert_eq!(disks.len(), 2, "{disks:?}");
    assert_eq!(disks[0].id, "img0");
    assert_eq!(disks[0].number, None);
    assert_eq!(disks[0].model, "hfsplus-basic.img");
    let vols = volumes(&disks);
    assert_eq!(
        vols[0],
        ("img0/p1".into(), VolumeState::Mounted { letter: 'D' })
    );
    let locked = vols
        .iter()
        .find(|(_, s)| *s == VolumeState::Locked)
        .map(|(id, _)| id.clone())
        .expect("a locked volume");
    assert!(locked.starts_with("img1/"), "{locked}");

    // Settings round trip, persisted to settings.json.
    assert_eq!(
        c.call(&Request::GetSettings),
        Response::Settings {
            settings: Settings::default()
        }
    );
    let new = Settings {
        auto_mount: false,
        notify_on_mount: false,
        show_hidden_files: true,
        allow_writing: false,
    };
    assert_eq!(
        c.call(&Request::SetSettings {
            settings: new.clone()
        }),
        Response::Ok
    );
    assert_eq!(
        c.call(&Request::GetSettings),
        Response::Settings {
            settings: new.clone()
        }
    );
    assert_eq!(store.load_settings(), new);

    // Unmount / mount, with events.
    assert_eq!(
        c.call(&Request::Unmount {
            volume_id: "img0/p1".into()
        }),
        Response::Ok
    );
    assert_eq!(
        wait_for(&mut sub, |e| matches!(e, Event::Unmounted { .. })),
        Event::Unmounted {
            volume_id: "img0/p1".into()
        }
    );

    // Writing is off (the default): a writable mount is refused and the
    // volume stays unmounted. Every volume reports why it can't be written.
    assert_eq!(
        c.call(&Request::Mount {
            volume_id: "img0/p1".into(),
            letter: None,
            writable: true,
        }),
        Response::Error {
            message: WRITING_OFF_REASON.into()
        }
    );
    match c.call(&Request::ListDisks) {
        Response::Disks { disks } => {
            let all: Vec<_> = disks.iter().flat_map(|d| &d.volumes).collect();
            assert_eq!(all[0].state, VolumeState::Unmounted);
            assert!(all.iter().all(|v| !v.writable));
            let apfs = all.iter().find(|v| v.id == locked).unwrap();
            assert_eq!(
                apfs.write_refusal.as_deref(),
                Some(orchardfs_engine::APFS_WRITE_REFUSAL)
            );
        }
        other => panic!("{other:?}"),
    }

    assert_eq!(
        c.call(&Request::Mount {
            volume_id: "img0/p1".into(),
            letter: Some('q'),
            writable: false,
        }),
        Response::Ok
    );
    assert_eq!(
        wait_for(&mut sub, |e| matches!(e, Event::Mounted { .. })),
        Event::Mounted {
            volume_id: "img0/p1".into(),
            letter: 'Q'
        }
    );
    match wait_for(&mut sub, |e| matches!(e, Event::DisksChanged { .. })) {
        Event::DisksChanged { disks } => {
            assert_eq!(volumes(&disks)[0].1, VolumeState::Mounted { letter: 'Q' })
        }
        _ => unreachable!(),
    }
    assert!(matches!(
        c.call(&Request::Mount {
            volume_id: "nope".into(),
            letter: None,
            writable: false,
        }),
        Response::Error { .. }
    ));

    // Unlock: wrong password, then the right one (real APFS unlock).
    assert_eq!(
        c.call(&Request::Unlock {
            volume_id: locked.clone(),
            password: "wrong".into(),
            letter: None,
        }),
        Response::WrongPassword
    );
    assert_eq!(
        c.call(&Request::Unlock {
            volume_id: locked.clone(),
            password: PASSWORD.into(),
            letter: Some('K'),
        }),
        Response::Ok
    );
    assert_eq!(
        wait_for(&mut sub, |e| matches!(e, Event::Mounted { .. })),
        Event::Mounted {
            volume_id: locked.clone(),
            letter: 'K'
        }
    );

    // Several clients at once.
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let pipe = pipe.clone();
            thread::spawn(move || {
                let mut c = Client::connect(&pipe);
                for _ in 0..5 {
                    match c.call(&Request::ListDisks) {
                        Response::Disks { disks } => assert_eq!(disks.len(), 2),
                        other => panic!("{other:?}"),
                    }
                }
            })
        })
        .collect();
    handles.into_iter().for_each(|h| h.join().unwrap());

    // Eject an image disk: volumes unmounted, disk gone.
    assert_eq!(
        c.call(&Request::Eject {
            disk_id: "img0".into()
        }),
        Response::Ok
    );
    assert_eq!(
        wait_for(&mut sub, |e| matches!(e, Event::Unmounted { .. })),
        Event::Unmounted {
            volume_id: "img0/p1".into()
        }
    );
    wait_for(
        &mut sub,
        |e| matches!(e, Event::DisksChanged { disks } if disks.len() == 1 && disks[0].id == "img1"),
    );

    // Protocol mismatch: the service answers Hello, then hangs up.
    let mut old = Client::connect(&pipe);
    assert!(matches!(
        old.call(&Request::Hello { protocol: 999 }),
        Response::Hello {
            protocol: PROTOCOL_VERSION,
            ..
        }
    ));
    assert!(old.read::<Response>().is_none());

    // Garbage and over-long lines get an error, then the connection closes.
    let mut bad = Client::connect(&pipe);
    bad.reader.get_mut().write_all(b"not json\n").unwrap();
    assert!(matches!(
        bad.read::<Response>(),
        Some(Response::Error { .. })
    ));
    let mut long = Client::connect(&pipe);
    let mut line = vec![b'x'; MAX_LINE + 10];
    line.push(b'\n');
    let _ = long.reader.get_mut().write_all(&line);
    assert!(matches!(
        long.read::<Response>(),
        Some(Response::Error { .. })
    ));

    // Stop: everything unmounted, the event stream ends.
    tx.send(Command::Shutdown).unwrap();
    worker.join().unwrap();
    server.stop();
    loop {
        match sub.read::<Event>() {
            Some(Event::Unmounted { .. }) | Some(Event::DisksChanged { .. }) => {}
            None => break,
            Some(other) => panic!("{other:?}"),
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A slow unlock (PBKDF2 with a hostile iteration count) runs off the
/// worker thread: other requests are answered meanwhile.
#[test]
fn slow_unlock_does_not_block_other_requests() {
    let dir = std::env::temp_dir().join(format!("orchard-service-ipc-slow-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let images = vec![fixture(&dir, "apfs-encrypted")];
    let pipe = format!(r"\\.\pipe\orchard-service-test-slow-{}", std::process::id());
    let store = Store::new(dir.join("data"));

    let (tx, rx) = mpsc::channel();
    let server = ipc_server::start(&pipe, tx.clone()).unwrap();
    let worker = worker::spawn(
        move || {
            Core::new(
                FakePlatform {
                    unlock_delay: Duration::from_secs(3),
                    ..Default::default()
                },
                store,
            )
        },
        WorkerConfig {
            physical: false,
            images,
        },
        tx.clone(),
        rx,
    );

    let mut c = Client::connect(&pipe);
    let disks = match c.call(&Request::ListDisks) {
        Response::Disks { disks } => disks,
        other => panic!("{other:?}"),
    };
    let locked = volumes(&disks)
        .into_iter()
        .find(|(_, s)| *s == VolumeState::Locked)
        .map(|(id, _)| id)
        .expect("a locked volume");

    let unlock_pipe = pipe.clone();
    let unlock_id = locked.clone();
    let started = Instant::now();
    let unlocking = thread::spawn(move || {
        Client::connect(&unlock_pipe).call(&Request::Unlock {
            volume_id: unlock_id,
            password: PASSWORD.into(),
            letter: None,
        })
    });
    thread::sleep(Duration::from_millis(300));

    // A second unlock of the same volume is refused at once.
    let mut c2 = Client::connect(&pipe);
    assert!(matches!(
        c2.call(&Request::Unlock {
            volume_id: locked.clone(),
            password: PASSWORD.into(),
            letter: None,
        }),
        Response::Error { .. }
    ));
    // Other requests are answered while the unlock runs.
    let t = Instant::now();
    assert!(matches!(
        c.call(&Request::ListDisks),
        Response::Disks { .. }
    ));
    assert!(matches!(
        c.call(&Request::GetSettings),
        Response::Settings { .. }
    ));
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "requests waited {:?} for the unlock",
        t.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "unlock finished too early"
    );

    assert_eq!(unlocking.join().unwrap(), Response::Ok);
    assert!(started.elapsed() >= Duration::from_secs(3));
    match c.call(&Request::ListDisks) {
        Response::Disks { disks } => {
            let state = volumes(&disks)
                .into_iter()
                .find(|(id, _)| *id == locked)
                .unwrap()
                .1;
            assert!(matches!(state, VolumeState::Mounted { .. }), "{state:?}");
        }
        other => panic!("{other:?}"),
    }

    tx.send(Command::Shutdown).unwrap();
    worker.join().unwrap();
    server.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// A client that connects and sends nothing (or half a line) is
/// disconnected after the read timeout.
#[test]
fn idle_client_is_disconnected() {
    let pipe = format!(r"\\.\pipe\orchard-service-test-idle-{}", std::process::id());
    let dir = std::env::temp_dir().join(format!("orchard-service-ipc-idle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = Store::new(dir.join("data"));
    let (tx, rx) = mpsc::channel();
    let server = ipc_server::start(&pipe, tx.clone()).unwrap();
    let worker = worker::spawn(
        move || Core::new(FakePlatform::default(), store),
        WorkerConfig {
            physical: false,
            images: vec![],
        },
        tx.clone(),
        rx,
    );
    let mut slow = Client::connect(&pipe);
    slow.reader.get_mut().write_all(b"{\"type\":").unwrap();
    let t = Instant::now();
    assert!(slow.read::<Response>().is_none(), "connection closed");
    let waited = t.elapsed();
    assert!(
        waited >= ipc_server::READ_TIMEOUT - Duration::from_secs(1)
            && waited < ipc_server::READ_TIMEOUT + Duration::from_secs(3),
        "{waited:?}"
    );
    // The server still serves others.
    let mut c = Client::connect(&pipe);
    assert!(matches!(
        c.call(&Request::ListDisks),
        Response::Disks { .. }
    ));

    tx.send(Command::Shutdown).unwrap();
    worker.join().unwrap();
    server.stop();
    let _ = fs::remove_dir_all(&dir);
}
