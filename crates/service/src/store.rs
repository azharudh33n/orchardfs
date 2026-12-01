//! Files the service keeps in its data folder (`%ProgramData%\Orchard`):
//!
//! * `settings.json`: [`Settings`] chosen in the app.
//! * `state.json`: [`State`], bookkeeping that must survive a crash or reboot.
//! * `logs\service.log`: see [`crate::logging`].
//!
//! On Windows every read and write goes through `crate::securedir`: the
//! folder must not be a junction or link, must be owned by SYSTEM or
//! Administrators (or the account running this process) and must not be
//! writable by anyone else; files are replaced by renaming a new file by
//! handle, never written through a path. When the folder fails these checks
//! at start, the service keeps settings and state in memory only
//! ([`Store::open`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use orchardfs_ipc::Settings;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Largest settings or state file accepted.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// Service bookkeeping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Drive letters whose `DriveIcons\<letter>` registry key this service
    /// created. Only these keys are ever deleted, and only while their
    /// `DefaultIcon` is still Orchard's icon (the file can be tampered with).
    #[serde(default)]
    pub drive_icons: BTreeSet<char>,
    /// Last drive letter used per volume UUID, so a volume gets the same
    /// letter next time when that letter is free.
    #[serde(default)]
    pub letters: BTreeMap<String, char>,
}

/// The data folder.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    /// `false`: settings and state live in memory only.
    persist: bool,
}

impl Store {
    /// A store in `dir`. The folder is created (with a protected ACL) and
    /// verified on every access.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            persist: true,
        }
    }

    /// Like [`Store::new`], but checks the folder now. When it is not safe
    /// (see the module documentation) the store keeps everything in memory
    /// and the reason is returned for the log.
    pub fn open(dir: impl Into<PathBuf>) -> (Self, Option<String>) {
        let mut store = Self::new(dir);
        let problem = match store.verify() {
            Ok(()) => None,
            Err(e) => {
                store.persist = false;
                Some(format!(
                    "{} cannot be used safely ({e}); settings and state are kept in memory \
                     only. Delete the folder and reinstall Orchard to fix this.",
                    store.dir.display()
                ))
            }
        };
        (store, problem)
    }

    /// Settings and state are saved to disk.
    pub fn persistent(&self) -> bool {
        self.persist
    }

    /// `%ProgramData%\Orchard`.
    pub fn default_dir() -> PathBuf {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("Orchard")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The log folder, or `None` when nothing may be written to disk.
    pub fn log_dir(&self) -> Option<PathBuf> {
        self.persist.then(|| self.dir.join("logs"))
    }

    /// Saved settings, or the defaults when the file is missing or unreadable.
    pub fn load_settings(&self) -> Settings {
        self.load("settings.json")
    }

    pub fn save_settings(&self, settings: &Settings) -> io::Result<()> {
        self.save("settings.json", settings)
    }

    pub fn load_state(&self) -> State {
        self.load("state.json")
    }

    pub fn save_state(&self, state: &State) -> io::Result<()> {
        self.save("state.json", state)
    }

    fn load<T: DeserializeOwned + Default>(&self, name: &str) -> T {
        if !self.persist {
            return T::default();
        }
        let path = self.dir.join(name);
        match self.read(name) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::warn!("{} is not valid ({e}); using defaults", path.display());
                T::default()
            }),
            Ok(None) => T::default(),
            Err(e) => {
                tracing::warn!("cannot read {}: {e}; using defaults", path.display());
                T::default()
            }
        }
    }

    /// Replace `name` atomically (see the module documentation).
    fn save<T: Serialize>(&self, name: &str, value: &T) -> io::Result<()> {
        if !self.persist {
            return Err(io::Error::other(
                "the data folder is not safe to use, so nothing is saved",
            ));
        }
        let json = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        self.write(name, &json)
    }
}

#[cfg(windows)]
impl Store {
    fn verify(&self) -> io::Result<()> {
        crate::securedir::Dir::open(&self.dir).map(drop)
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        crate::securedir::Dir::open(&self.dir)?.read_file(name, MAX_FILE_BYTES)
    }

    fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        crate::securedir::Dir::open(&self.dir)?.replace_file(name, data)
    }
}

/// Other systems: plain file access (the service runs on Windows only).
#[cfg(not(windows))]
impl Store {
    fn verify(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(self.dir.join(name)) {
            Ok(b) if b.len() as u64 <= MAX_FILE_BYTES => Ok(Some(b)),
            Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "file too large")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, self.dir.join(name))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn temp_store(tag: &str) -> Store {
        let dir = std::env::temp_dir().join(format!(
            "orchard-service-store-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    #[test]
    fn settings_round_trip_and_defaults() {
        let store = temp_store("settings");
        assert_eq!(store.load_settings(), Settings::default());
        let s = Settings {
            auto_mount: false,
            notify_on_mount: false,
            show_hidden_files: true,
            allow_writing: true,
        };
        store.save_settings(&s).unwrap();
        assert_eq!(store.load_settings(), s);
        assert_eq!(Store::new(store.dir()).load_settings(), s);
        fs::remove_dir_all(store.dir()).unwrap();
    }

    #[test]
    fn corrupt_files_fall_back_to_defaults() {
        let store = temp_store("corrupt");
        fs::create_dir_all(store.dir()).unwrap();
        fs::write(store.dir().join("settings.json"), b"{not json").unwrap();
        fs::write(store.dir().join("state.json"), b"[]").unwrap();
        assert_eq!(store.load_settings(), Settings::default());
        assert_eq!(store.load_state(), State::default());
        fs::remove_dir_all(store.dir()).unwrap();
    }

    #[test]
    fn state_round_trip() {
        let store = temp_store("state");
        let mut st = State::default();
        st.drive_icons.insert('O');
        st.letters.insert("00ff".into(), 'M');
        store.save_state(&st).unwrap();
        assert_eq!(store.load_state(), st);
        fs::remove_dir_all(store.dir()).unwrap();
    }

    #[test]
    fn memory_only_store_saves_nothing() {
        let mut store = temp_store("memory");
        store.persist = false;
        assert!(store.save_settings(&Settings::default()).is_err());
        assert!(store.log_dir().is_none());
        assert!(!store.dir().exists());
        assert_eq!(store.load_state(), State::default());
    }

    #[cfg(windows)]
    #[test]
    fn junction_as_data_folder_is_refused() {
        let store = temp_store("junction");
        let target = std::env::temp_dir().join(format!(
            "orchard-service-store-junction-target-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&target);
        fs::create_dir_all(&target).unwrap();
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(store.dir())
            .arg(&target)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J failed");
        let (store, problem) = Store::open(store.dir());
        assert!(!store.persistent());
        assert!(problem.unwrap().contains("junction"));
        assert!(store.save_state(&State::default()).is_err());
        assert!(
            fs::read_dir(&target).unwrap().next().is_none(),
            "nothing written through the junction"
        );
        fs::remove_dir(store.dir()).unwrap();
        fs::remove_dir_all(&target).unwrap();
    }
}
