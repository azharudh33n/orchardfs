//! The real [`Platform`]: WinFsp mounts and the Explorer `DriveIcons` keys.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use orchardfs_vfs::{BlockDevice, Filesystem};
use orchardfs_winmount::{MountHandle, MountOptions};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_SZ,
};

use crate::core::{Platform, UnlockError};

const DRIVE_ICONS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";

pub struct WindowsPlatform {
    icon: PathBuf,
}

impl WindowsPlatform {
    pub fn new() -> Self {
        Self {
            icon: drive_icon_path(),
        }
    }
}

impl Default for WindowsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for WindowsPlatform {
    type Mount = MountHandle;

    fn free_letters(&self) -> Vec<char> {
        orchardfs_winmount::free_drive_letters()
    }

    fn mount(
        &mut self,
        fs: Arc<dyn Filesystem>,
        letter: char,
        label: &str,
        show_hidden: bool,
    ) -> Result<MountHandle, String> {
        orchardfs_winmount::mount(
            fs,
            MountOptions {
                letter: Some(letter),
                label: Some(label.to_string()),
                show_hidden,
            },
        )
        .map_err(|e| e.to_string())
    }

    fn drive_icon_exists(&self, letter: char) -> bool {
        let mut key = HKEY::default();
        let path = HSTRING::from(format!(r"{DRIVE_ICONS}\{letter}"));
        // SAFETY: `path` is NUL-terminated and `key` is a live out-parameter.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                &path,
                None,
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        if rc.is_ok() {
            // SAFETY: `key` was opened above.
            unsafe {
                let _ = RegCloseKey(key);
            }
        }
        rc.is_ok()
    }

    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()> {
        let icon = self.icon.to_string_lossy();
        set_default_value(&format!(r"{DRIVE_ICONS}\{letter}\DefaultIcon"), &icon)?;
        set_default_value(&format!(r"{DRIVE_ICONS}\{letter}\DefaultLabel"), label)
    }

    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()> {
        let path = HSTRING::from(format!(r"{DRIVE_ICONS}\{letter}"));
        // SAFETY: `path` is NUL-terminated. Deletes the key and its subkeys.
        let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &path) };
        if rc.is_ok() || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(win32(rc))
        }
    }

    fn unlock(
        &self,
        device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
        password: &str,
    ) -> Result<Arc<dyn Filesystem>, UnlockError> {
        crate::unlock::open_encrypted(device, id_suffix, password)
    }
}

fn win32(rc: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(rc.0 as i32)
}

/// Create `HKLM\<subkey>` and set its default value to `value` (REG_SZ).
fn set_default_value(subkey: &str, value: &str) -> io::Result<()> {
    let path = HSTRING::from(subkey);
    let mut key = HKEY::default();
    // SAFETY: `path` is NUL-terminated and `key` is a live out-parameter.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            &path,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_WOW64_64KEY,
            None,
            &mut key,
            None,
        )
    };
    if rc.is_err() {
        return Err(win32(rc));
    }
    let data: Vec<u8> = value
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    // SAFETY: `key` is open; `data` is a NUL-terminated UTF-16 string.
    let rc = unsafe { RegSetValueExW(key, PCWSTR::null(), None, REG_SZ, Some(&data)) };
    // SAFETY: `key` was opened above.
    unsafe {
        let _ = RegCloseKey(key);
    }
    if rc.is_err() {
        return Err(win32(rc));
    }
    Ok(())
}

/// `HKLM\SOFTWARE\Orchard\InstallDir` (written by the installer).
fn install_dir() -> Option<PathBuf> {
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds `size` bytes; `size` is a live in/out parameter.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows::core::w!(r"SOFTWARE\Orchard"),
            windows::core::w!("InstallDir"),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if rc.is_err() {
        return None;
    }
    let units = &buf[..(size as usize / 2).min(buf.len())];
    let s = String::from_utf16_lossy(units);
    Some(PathBuf::from(s.trim_end_matches('\0')))
}

/// `<install dir>\orchard-drive.ico`, or next to the executable.
pub fn drive_icon_path() -> PathBuf {
    const ICON: &str = "orchard-drive.ico";
    if let Some(p) = install_dir().map(|d| d.join(ICON)).filter(|p| p.is_file()) {
        return p;
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join(ICON)))
        .unwrap_or_else(|| PathBuf::from(ICON))
}
