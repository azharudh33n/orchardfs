//! Files the service keeps in its data folder (`%ProgramData%\Orchard`):
//!
//! * `settings.json`: [`Settings`] chosen in the app.
//! * `state.json`: [`State`], bookkeeping that must survive a crash or reboot.
//! * `logs\service.log`: see [`crate::logging`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use orchardfs_ipc::Settings;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Service bookkeeping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Drive letters whose `DriveIcons\<letter>` registry key this service
    /// created. Only these keys are ever deleted.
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
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `%ProgramData%\Orchard`.
    pub fn default_dir() -> PathBuf {
        let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(base).join("Orchard")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn log_dir(&self) -> PathBuf {
        self.dir.join("logs")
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
        let path = self.dir.join(name);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                tracing::warn!("{} is not valid ({e}); using defaults", path.display());
                T::default()
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => T::default(),
            Err(e) => {
                tracing::warn!("cannot read {}: {e}; using defaults", path.display());
                T::default()
            }
        }
    }

    /// Write `name` atomically: a temporary file, then a rename over the old
    /// file. The folder is created with the ACL inherited from its parent.
    fn save<T: Serialize>(&self, name: &str, value: &T) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        let json = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
        fs::write(&tmp, json)?;
        fs::rename(&tmp, &path)
    }
}

#[cfg(test)]
mod tests {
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
}
