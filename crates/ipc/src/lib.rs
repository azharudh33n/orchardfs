//! Protocol between the Orchard service (LocalSystem) and the Orchard app.
//!
//! Transport: named pipe [`PIPE_NAME`], newline-delimited JSON. The client
//! writes one [`Request`] line and reads one [`Response`] line. After
//! [`Request::Subscribe`] the connection stays open and the service writes
//! one [`Event`] line per change until the client disconnects.

use std::io::{self, BufRead, Write};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const PIPE_NAME: &str = r"\\.\pipe\orchard-service";

/// Bump when a message changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Hello {
        protocol: u32,
    },
    ListDisks,
    Mount {
        volume_id: String,
        letter: Option<char>,
        /// Mount with write access. The service refuses unless
        /// [`Settings::allow_writing`] is on and the volume has no
        /// [`Volume::write_refusal`]. The app sends `true` only after the
        /// user confirmed writing for this mount. Absent (older apps):
        /// read-only.
        #[serde(default)]
        writable: bool,
    },
    Unmount {
        volume_id: String,
    },
    /// Unlock an encrypted APFS volume with its password, then mount it.
    /// The service never stores the password.
    Unlock {
        volume_id: String,
        password: String,
        letter: Option<char>,
    },
    /// Unmount every volume of the disk and release it (close every
    /// handle) for safe removal. The service does not ask Windows to eject
    /// the device: the app does that in the user's session, with
    /// [`Disk::device_instance_id`], after this request answers `Ok`.
    Eject {
        disk_id: String,
    },
    GetSettings,
    SetSettings {
        settings: Settings,
    },
    Subscribe,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello {
        protocol: u32,
        service_version: String,
    },
    Disks {
        disks: Vec<Disk>,
    },
    Ok,
    Settings {
        settings: Settings,
    },
    Subscribed,
    /// Answer to [`Request::Unlock`] when the password is wrong.
    WrongPassword,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Disks or volumes changed. Carries the full new list.
    DisksChanged {
        disks: Vec<Disk>,
    },
    Mounted {
        volume_id: String,
        letter: char,
    },
    Unmounted {
        volume_id: String,
    },
    Error {
        volume_id: Option<String>,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Disk {
    /// Stable for the life of the connection, e.g. `"disk3"` or an image path hash.
    pub id: String,
    /// Windows disk number (`\\.\PhysicalDriveN`), `None` for image files.
    pub number: Option<u32>,
    /// Vendor/model string, or image file name.
    pub model: String,
    pub size_bytes: u64,
    pub removable: bool,
    /// Plug and Play device instance id of the disk device (e.g.
    /// `SCSI\DISK&VEN_...\...`), used by the app to eject it. `None` for
    /// image files. Absent in messages from older services.
    #[serde(default)]
    pub device_instance_id: Option<String>,
    pub volumes: Vec<Volume>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Volume {
    /// Unique across disks, e.g. `"disk3/p2/v0"`.
    pub id: String,
    pub name: String,
    pub fs: FsKind,
    pub size_bytes: u64,
    pub free_bytes: u64,
    pub encrypted: bool,
    pub state: VolumeState,
    /// Mounted with write access. Absent in messages from older services.
    #[serde(default)]
    pub writable: bool,
    /// Why this volume can't be mounted with write access (unsupported file
    /// system or feature), or `None` when it can. Absent in messages from
    /// older services.
    #[serde(default)]
    pub write_refusal: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsKind {
    Apfs,
    HfsPlus,
    Hfsx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum VolumeState {
    Unmounted,
    Mounted {
        letter: char,
    },
    /// Encrypted volume waiting for a password ([`Request::Unlock`]).
    Locked,
    /// Cannot be mounted (encrypted, unsupported feature, corrupt).
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Mount Mac volumes automatically when a disk arrives.
    pub auto_mount: bool,
    /// Show a notification when a volume is mounted.
    pub notify_on_mount: bool,
    /// Show hidden Mac files (names starting with `.`, Finder-hidden).
    pub show_hidden_files: bool,
    /// Allow mounting volumes with write access (experimental). Off by
    /// default; each writable mount still needs [`Request::Mount`] with
    /// `writable: true`. Absent in older settings files and apps: off.
    #[serde(default)]
    pub allow_writing: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_mount: true,
            notify_on_mount: true,
            show_hidden_files: false,
            allow_writing: false,
        }
    }
}

/// Write one message as a JSON line and flush.
pub fn write_message<T: Serialize, W: Write>(w: &mut W, msg: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// Maximum accepted line length (1 MiB) to bound memory use.
pub const MAX_LINE: usize = 1 << 20;

/// Read one JSON line. Returns `Ok(None)` at end of stream.
pub fn read_message<T: DeserializeOwned, R: BufRead>(r: &mut R) -> io::Result<Option<T>> {
    let mut line = Vec::new();
    let mut limited = <&mut R as io::Read>::take(r, MAX_LINE as u64 + 1);
    let n = limited.read_until(b'\n', &mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > MAX_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too long",
        ));
    }
    serde_json::from_slice(&line)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_over_a_byte_stream() {
        let mut buf = Vec::new();
        let req = Request::Mount {
            volume_id: "disk3/p2/v0".into(),
            letter: Some('M'),
            writable: true,
        };
        write_message(&mut buf, &req).unwrap();
        write_message(&mut buf, &Request::ListDisks).unwrap();
        let mut r = io::BufReader::new(&buf[..]);
        assert_eq!(read_message::<Request, _>(&mut r).unwrap(), Some(req));
        assert_eq!(
            read_message::<Request, _>(&mut r).unwrap(),
            Some(Request::ListDisks)
        );
        assert_eq!(read_message::<Request, _>(&mut r).unwrap(), None);
    }

    #[test]
    fn wire_format_is_stable() {
        let v = Volume {
            id: "d/v".into(),
            name: "Mac SSD".into(),
            fs: FsKind::Apfs,
            size_bytes: 1,
            free_bytes: 0,
            encrypted: false,
            state: VolumeState::Mounted { letter: 'M' },
            writable: false,
            write_refusal: Some("APFS writing is not supported yet".into()),
        };
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            r#"{"id":"d/v","name":"Mac SSD","fs":"apfs","size_bytes":1,"free_bytes":0,"encrypted":false,"state":{"state":"mounted","letter":"M"},"writable":false,"write_refusal":"APFS writing is not supported yet"}"#
        );
    }

    #[test]
    fn write_fields_are_optional_on_the_wire() {
        // Messages from v0.1 apps and services, and v0.1 settings files.
        let mount: Request =
            serde_json::from_str(r#"{"type":"mount","volume_id":"disk3/p1","letter":null}"#)
                .unwrap();
        assert_eq!(
            mount,
            Request::Mount {
                volume_id: "disk3/p1".into(),
                letter: None,
                writable: false,
            }
        );
        let writable: Request = serde_json::from_str(
            r#"{"type":"mount","volume_id":"disk3/p1","letter":"m","writable":true}"#,
        )
        .unwrap();
        assert!(matches!(writable, Request::Mount { writable: true, .. }));

        let old_volume = r#"{"id":"d/v","name":"A","fs":"hfs_plus","size_bytes":1,"free_bytes":0,"encrypted":false,"state":{"state":"unmounted"}}"#;
        let v: Volume = serde_json::from_str(old_volume).unwrap();
        assert!(!v.writable);
        assert_eq!(v.write_refusal, None);

        let old_settings =
            r#"{"auto_mount":true,"notify_on_mount":false,"show_hidden_files":true}"#;
        let s: Settings = serde_json::from_str(old_settings).unwrap();
        assert!(!s.allow_writing);
        assert!(!Settings::default().allow_writing, "writing is opt-in");
        let json = serde_json::to_string(&Settings {
            allow_writing: true,
            ..s
        })
        .unwrap();
        assert!(json.contains(r#""allow_writing":true"#), "{json}");
    }

    #[test]
    fn disk_instance_id_is_optional_on_the_wire() {
        let old = r#"{"id":"disk3","number":3,"model":"T7","size_bytes":1,"removable":true,"volumes":[]}"#;
        let d: Disk = serde_json::from_str(old).unwrap();
        assert_eq!(d.device_instance_id, None);
        let new = Disk {
            device_instance_id: Some(r"USBSTOR\DISK&VEN_X\1".into()),
            ..d
        };
        let json = serde_json::to_string(&new).unwrap();
        assert!(
            json.contains(r#""device_instance_id":"USBSTOR\\DISK&VEN_X\\1""#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Disk>(&json).unwrap(), new);
    }

    #[test]
    fn rejects_garbage() {
        let mut r = io::BufReader::new(&b"not json\n"[..]);
        assert!(read_message::<Request, _>(&mut r).is_err());
    }
}
