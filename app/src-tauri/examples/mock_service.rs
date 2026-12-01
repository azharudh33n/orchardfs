//! Fake Orchard service for developing and screenshotting the app.
//!
//! Serves `\\.\pipe\orchard-service` with made-up disks and emits events.
//!
//! ```text
//! cargo run -p orchardfs-app --example mock_service              # three disks
//! cargo run -p orchardfs-app --example mock_service -- --empty   # no disks
//! cargo run -p orchardfs-app --example mock_service -- --hotplug 15
//! ```
//!
//! `--hotplug N` plugs the USB stick in and out every N seconds.
//! The locked volume "Backups" unlocks with the password `orchard`.
//! Stop the process to see the "service not running" state.
//!
//! With an installed Orchard service running, serve another pipe and point a
//! debug build of the app at it: set `ORCHARD_PIPE=\\.\pipe\orchard-mock` for both.
//!
//! Write access follows the `allow_writing` setting (off at start). The HFS+
//! volumes "Photos 2014" and "Media" can be mounted writable; APFS volumes
//! carry a write refusal. Unmounting or ejecting a writable volume takes two
//! seconds, as if it were flushing changes.

use std::fs::File;
use std::io::BufReader;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use orchardfs_ipc::{
    read_message, write_message, Disk, Event, FsKind, Request, Response, Settings, Volume,
    VolumeState, PIPE_NAME, PROTOCOL_VERSION,
};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

const GB: u64 = 1_000_000_000;
/// The one password the mock accepts for the locked volume.
const MOCK_PASSWORD: &str = "orchard";
/// What the service says about APFS volumes until APFS writing exists.
const APFS_REFUSAL: &str = "APFS writing is not supported yet.";
/// How long the mock pretends to flush a writable volume.
const FLUSH: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Mock {
    disks: Vec<Disk>,
    settings: Settings,
    subscribers: Vec<Sender<Event>>,
}

type Shared = Arc<Mutex<Mock>>;

impl Mock {
    fn broadcast(&mut self, ev: Event) {
        self.subscribers.retain(|s| s.send(ev.clone()).is_ok());
    }

    fn changed(&mut self) {
        let disks = self.disks.clone();
        self.broadcast(Event::DisksChanged { disks });
    }

    fn volume_mut(&mut self, id: &str) -> Option<&mut Volume> {
        self.disks
            .iter_mut()
            .flat_map(|d| &mut d.volumes)
            .find(|v| v.id == id)
    }

    fn free_letter(&self) -> char {
        let used: Vec<char> = self
            .disks
            .iter()
            .flat_map(|d| &d.volumes)
            .filter_map(|v| match v.state {
                VolumeState::Mounted { letter } => Some(letter),
                _ => None,
            })
            .collect();
        ('M'..='Z').find(|c| !used.contains(c)).unwrap_or('Z')
    }

    fn mount(&mut self, id: &str, letter: Option<char>, writable: bool) -> Response {
        let letter = letter.unwrap_or_else(|| self.free_letter());
        let allow_writing = self.settings.allow_writing;
        let Some(v) = self.volume_mut(id) else {
            return error("No such volume.");
        };
        match &v.state {
            VolumeState::Mounted { .. } => return error("The volume is already mounted."),
            VolumeState::Locked => return error("Unlock the volume first."),
            VolumeState::Unavailable { reason } => return error(reason.clone()),
            VolumeState::Unmounted => {}
        }
        if writable && !allow_writing {
            return error("Writing to Mac drives is turned off in Settings.");
        }
        if let (true, Some(reason)) = (writable, &v.write_refusal) {
            return error(format!("Can't write to {}: {reason}", v.name));
        }
        v.state = VolumeState::Mounted { letter };
        v.writable = writable;
        self.broadcast(Event::Mounted {
            volume_id: id.into(),
            letter,
        });
        self.changed();
        Response::Ok
    }

    fn unlock(&mut self, id: &str, password: &str, letter: Option<char>) -> Response {
        let Some(v) = self.volume_mut(id) else {
            return error("No such volume.");
        };
        if v.state != VolumeState::Locked {
            return error("The volume is not locked.");
        }
        if password != MOCK_PASSWORD {
            return Response::WrongPassword;
        }
        v.state = VolumeState::Unmounted;
        self.mount(id, letter, false)
    }

    fn unmount(&mut self, id: &str) -> Response {
        let Some(v) = self.volume_mut(id) else {
            return error("No such volume.");
        };
        if !matches!(v.state, VolumeState::Mounted { .. }) {
            return error("The volume is not mounted.");
        }
        v.state = VolumeState::Unmounted;
        v.writable = false;
        self.broadcast(Event::Unmounted {
            volume_id: id.into(),
        });
        self.changed();
        Response::Ok
    }

    /// Whether this request flushes a writable volume (unmount or eject).
    fn flushes(&self, req: &Request) -> bool {
        let writable = |v: &Volume| matches!(v.state, VolumeState::Mounted { .. }) && v.writable;
        let mut volumes = self
            .disks
            .iter()
            .flat_map(|d| d.volumes.iter().map(move |v| (d.id.as_str(), v)));
        match req {
            Request::Unmount { volume_id } => {
                volumes.any(|(_, v)| &v.id == volume_id && writable(v))
            }
            Request::Eject { disk_id } => volumes.any(|(d, v)| d == disk_id && writable(v)),
            _ => false,
        }
    }

    fn eject(&mut self, disk_id: &str) -> Response {
        let Some(pos) = self.disks.iter().position(|d| d.id == disk_id) else {
            return error("No such disk.");
        };
        let disk = self.disks.remove(pos);
        for v in disk.volumes {
            if matches!(v.state, VolumeState::Mounted { .. }) {
                self.broadcast(Event::Unmounted { volume_id: v.id });
            }
        }
        self.changed();
        Response::Ok
    }

    /// Plug in a disk; auto-mount its volumes when the setting is on.
    fn arrive(&mut self, disk: Disk) {
        let ids: Vec<String> = disk
            .volumes
            .iter()
            .filter(|v| v.state == VolumeState::Unmounted)
            .map(|v| v.id.clone())
            .collect();
        self.disks.push(disk);
        self.changed();
        if self.settings.auto_mount {
            for id in ids {
                self.mount(&id, None, false);
            }
        }
    }
}

fn error(message: impl Into<String>) -> Response {
    Response::Error {
        message: message.into(),
    }
}

fn ssd() -> Disk {
    // One APFS container: the volumes share its space.
    let (size, free) = (1_000_204_886_016, 612_400_000_000);
    Disk {
        id: "disk2".into(),
        number: Some(2),
        model: "Samsung Portable SSD T7".into(),
        size_bytes: size,
        removable: true,
        // No real device behind a mock disk: the app only reports it released.
        device_instance_id: None,
        volumes: vec![
            Volume {
                id: "disk2/p2/v0".into(),
                name: "Macintosh HD".into(),
                fs: FsKind::Apfs,
                size_bytes: size,
                free_bytes: free,
                encrypted: false,
                state: VolumeState::Mounted { letter: 'M' },
                writable: false,
                write_refusal: Some(APFS_REFUSAL.into()),
            },
            Volume {
                id: "disk2/p2/v1".into(),
                name: "Projects".into(),
                fs: FsKind::Apfs,
                size_bytes: size,
                free_bytes: free,
                encrypted: false,
                state: VolumeState::Unmounted,
                writable: false,
                write_refusal: Some(APFS_REFUSAL.into()),
            },
        ],
    }
}

fn usb_stick(mounted: bool) -> Disk {
    Disk {
        id: "disk3".into(),
        number: Some(3),
        model: "SanDisk Ultra USB 3.0".into(),
        size_bytes: 61_530_000_000,
        removable: true,
        // No real device behind a mock disk: the app only reports it released.
        device_instance_id: None,
        volumes: vec![Volume {
            id: "disk3/p2/v0".into(),
            name: "Photos 2014".into(),
            fs: FsKind::HfsPlus,
            size_bytes: 61_320_000_000,
            free_bytes: 5_870_000_000,
            encrypted: false,
            state: if mounted {
                VolumeState::Mounted { letter: 'N' }
            } else {
                VolumeState::Unmounted
            },
            writable: false,
            write_refusal: None,
        }],
    }
}

fn passport() -> Disk {
    Disk {
        id: "disk4".into(),
        number: Some(4),
        model: "WD My Passport 25E2".into(),
        size_bytes: 2 * 1_000_204_886_016,
        removable: true,
        // No real device behind a mock disk: the app only reports it released.
        device_instance_id: None,
        volumes: vec![
            Volume {
                id: "disk4/p2/v0".into(),
                name: "Backups".into(),
                fs: FsKind::Apfs,
                size_bytes: 1_200 * GB,
                free_bytes: 410 * GB,
                encrypted: true,
                state: VolumeState::Locked,
                writable: false,
                write_refusal: Some(APFS_REFUSAL.into()),
            },
            Volume {
                id: "disk4/p3/v0".into(),
                name: "Media".into(),
                fs: FsKind::HfsPlus,
                size_bytes: 300 * GB,
                free_bytes: 96 * GB,
                encrypted: false,
                state: VolumeState::Unmounted,
                writable: false,
                write_refusal: None,
            },
            Volume {
                id: "disk4/p4/v0".into(),
                name: "Old Mac".into(),
                fs: FsKind::Hfsx,
                size_bytes: 500 * GB,
                free_bytes: 120 * GB,
                encrypted: false,
                state: VolumeState::Unavailable {
                    reason:
                        "The volume's catalog is damaged. Repair it with Disk Utility on a Mac."
                            .into(),
                },
                writable: false,
                write_refusal: None,
            },
        ],
    }
}

fn handle(shared: &Shared, req: Request) -> Response {
    // Pretend to flush writable volumes, without holding the lock.
    if shared.lock().unwrap().flushes(&req) {
        println!("   flushing writable volume");
        thread::sleep(FLUSH);
    }
    let mut m = shared.lock().unwrap();
    match req {
        Request::Hello { protocol } if protocol == PROTOCOL_VERSION => Response::Hello {
            protocol,
            service_version: format!("{}-mock", env!("CARGO_PKG_VERSION")),
        },
        Request::Hello { protocol } => error(format!("protocol {protocol} not supported")),
        Request::ListDisks => Response::Disks {
            disks: m.disks.clone(),
        },
        Request::Mount {
            volume_id,
            letter,
            writable,
        } => m.mount(&volume_id, letter, writable),
        Request::Unmount { volume_id } => m.unmount(&volume_id),
        Request::Unlock {
            volume_id,
            password,
            letter,
        } => m.unlock(&volume_id, &password, letter),
        Request::Eject { disk_id } => m.eject(&disk_id),
        Request::GetSettings => Response::Settings {
            settings: m.settings.clone(),
        },
        Request::SetSettings { settings } => {
            m.settings = settings;
            Response::Ok
        }
        Request::Subscribe => Response::Subscribed,
    }
}

fn serve_client(shared: Shared, pipe: File) -> std::io::Result<()> {
    let mut writer = pipe.try_clone()?;
    let mut reader = BufReader::new(pipe);
    while let Some(req) = read_message::<Request, _>(&mut reader)? {
        match &req {
            // Never print a password.
            Request::Unlock { volume_id, .. } => {
                println!("<- Unlock {{ volume_id: {volume_id:?}, password: <hidden> }}")
            }
            other => println!("<- {other:?}"),
        }
        let subscribe = req == Request::Subscribe;
        let resp = handle(&shared, req);
        write_message(&mut writer, &resp)?;
        if subscribe {
            let (tx, rx) = mpsc::channel();
            shared.lock().unwrap().subscribers.push(tx);
            for ev in rx {
                println!("-> {ev:?}");
                write_message(&mut writer, &ev)?;
            }
            return Ok(());
        }
    }
    Ok(())
}

fn pipe_name() -> String {
    std::env::var("ORCHARD_PIPE").unwrap_or_else(|_| PIPE_NAME.to_string())
}

fn create_instance() -> File {
    let name: Vec<u16> = pipe_name().encode_utf16().chain(Some(0)).collect();
    // SAFETY: valid NUL-terminated name; default security; checked below.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::null(),
        )
    };
    assert!(
        h != INVALID_HANDLE_VALUE,
        "CreateNamedPipeW failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `h` is a fresh, owned pipe handle.
    unsafe { File::from_raw_handle(h as RawHandle) }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let empty = args.iter().any(|a| a == "--empty");
    let hotplug = args
        .iter()
        .position(|a| a == "--hotplug")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse::<u64>().ok());

    let mut mock = Mock::default();
    if !empty {
        mock.disks = vec![ssd(), usb_stick(true), passport()];
    }
    let shared: Shared = Arc::new(Mutex::new(mock));

    if let Some(secs) = hotplug {
        let shared = shared.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(secs));
            let mut m = shared.lock().unwrap();
            if m.disks.iter().any(|d| d.id == "disk3") {
                println!("hotplug: SanDisk removed");
                m.eject("disk3");
            } else {
                println!("hotplug: SanDisk arrived");
                m.arrive(usb_stick(false));
            }
        });
    }

    println!(
        "mock Orchard service on {} ({} disks)",
        pipe_name(),
        shared.lock().unwrap().disks.len()
    );
    loop {
        let pipe = create_instance();
        // SAFETY: the handle in `pipe` stays open for this call.
        let ok = unsafe { ConnectNamedPipe(pipe_handle(&pipe), std::ptr::null_mut()) };
        // ERROR_PIPE_CONNECTED: the client connected between create and connect.
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            continue;
        }
        let shared = shared.clone();
        thread::spawn(move || {
            if let Err(e) = serve_client(shared, pipe) {
                println!("client gone: {e}");
            }
        });
    }
}

fn pipe_handle(f: &File) -> windows_sys::Win32::Foundation::HANDLE {
    use std::os::windows::io::AsRawHandle;
    f.as_raw_handle() as _
}
