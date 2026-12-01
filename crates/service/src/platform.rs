//! The real [`Platform`]: WinFsp mounts, the Explorer `DriveIcons` keys and
//! the Windows removable storage policy.

use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::Arc;

use orchardfs_vfs::{BlockDevice, Filesystem, FilesystemMut, WritableBlockDevice};
use orchardfs_winmount::{MountHandle, MountOptions};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};

use crate::core::{DiskSource, MountFs, Platform, UnlockError, Unlocker};

const DRIVE_ICONS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";
/// Group Policy "Removable Storage Access" (machine and user parts).
const STORAGE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";
/// "Removable Disks" device class (`GUID_DEVINTERFACE_DISK`).
const REMOVABLE_DISKS: &str = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";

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
        fs: MountFs,
        letter: char,
        label: &str,
        show_hidden: bool,
        owner: Option<&str>,
    ) -> Result<MountHandle, String> {
        let opts = MountOptions {
            letter: Some(letter),
            label: Some(label.to_string()),
            show_hidden,
        };
        match fs {
            MountFs::ReadOnly(fs) => orchardfs_winmount::mount_with_owner(fs, opts, owner),
            MountFs::Writable(fs) => orchardfs_winmount::mount_writable(fs, opts, owner),
        }
        .map_err(|e| e.to_string())
    }

    fn open_writable(
        &mut self,
        source: &DiskSource,
        id_suffix: &str,
    ) -> Result<Arc<dyn FilesystemMut>, String> {
        // A crafted drive must not take the service down: a panic in the
        // writer's open is a refusal.
        catch_unwind(AssertUnwindSafe(|| {
            let dev: Arc<dyn WritableBlockDevice> = match source {
                DiskSource::Physical(n) => Arc::new(
                    orchardfs_windisk::PhysicalDisk::open_writable(*n)
                        .map_err(|e| e.to_string())?,
                ),
                DiskSource::Image(path) => {
                    orchardfs_engine::open_image_rw(path).map_err(|e| e.to_string())?
                }
            };
            orchardfs_engine::open_volume_writable(dev, id_suffix)
        }))
        .unwrap_or_else(|_| Err("opening the volume for writing failed".into()))
    }

    fn sync_mount(&self, mount: &MountHandle) -> Result<(), String> {
        mount.sync().map_err(|e| e.to_string())
    }

    fn close_mount(&mut self, mount: MountHandle) -> Result<(), String> {
        mount.close().map_err(|e| e.to_string())
    }

    fn reopen_volume(
        &self,
        device: &Arc<dyn BlockDevice>,
        id_suffix: &str,
    ) -> Result<Arc<dyn Filesystem>, String> {
        let vols = catch_unwind(AssertUnwindSafe(|| {
            orchardfs_engine::open_volumes(device.clone())
        }))
        .map_err(|_| "reading the volume crashed the reader".to_string())?
        .map_err(|e| e.to_string())?;
        let vol = vols
            .into_iter()
            .find(|v| v.id_suffix == id_suffix)
            .ok_or_else(|| "the volume is gone".to_string())?;
        match (vol.fs, vol.unavailable_reason) {
            (Some(fs), _) => Ok(fs),
            (None, reason) => Err(reason.unwrap_or_else(|| "cannot be read".into())),
        }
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

    fn drive_icon_is_ours(&self, letter: char) -> bool {
        let value = reg_string(
            HKEY_LOCAL_MACHINE,
            &format!(r"{DRIVE_ICONS}\{letter}\DefaultIcon"),
            None,
        );
        value.is_some_and(|v| is_our_icon(&v, &self.icon.to_string_lossy()))
    }

    fn set_drive_icon(&mut self, letter: char, label: &str) -> io::Result<()> {
        let icon = self.icon.to_string_lossy();
        set_default_value(&format!(r"{DRIVE_ICONS}\{letter}\DefaultIcon"), &icon)?;
        set_default_value(&format!(r"{DRIVE_ICONS}\{letter}\DefaultLabel"), label)
    }

    fn clear_drive_icon(&mut self, letter: char) -> io::Result<()> {
        // Defense in depth: never delete a key whose icon is not ours.
        if self.drive_icon_exists(letter) && !self.drive_icon_is_ours(letter) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(r"DriveIcons\{letter} is not Orchard's"),
            ));
        }
        let path = HSTRING::from(format!(r"{DRIVE_ICONS}\{letter}"));
        // SAFETY: `path` is NUL-terminated. Deletes the key and its subkeys.
        let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &path) };
        if rc.is_ok() || rc == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(win32(rc))
        }
    }

    fn removable_storage_denied(&self) -> bool {
        storage_policy_denies()
    }

    fn removable_write_denied(&self) -> bool {
        storage_policy_denies_writing()
    }

    fn unlocker(&self) -> Unlocker {
        Arc::new(
            |device: &Arc<dyn BlockDevice>,
             id_suffix: &str,
             password: &str|
             -> Result<Arc<dyn Filesystem>, UnlockError> {
                crate::unlock::open_encrypted(device, id_suffix, password)
            },
        )
    }
}

/// `value` (a `DefaultIcon` string) names the icon file `ours`. Explorer
/// also accepts `path,index`, so an index suffix is ignored.
pub fn is_our_icon(value: &str, ours: &str) -> bool {
    let value = value.trim().trim_matches('"');
    let path = match value.rsplit_once(',') {
        Some((p, idx)) if idx.trim().parse::<i32>().is_ok() => p.trim().trim_matches('"'),
        _ => value,
    };
    !ours.is_empty() && path.eq_ignore_ascii_case(ours)
}

/// A policy key denies reading removable disks: `Deny_All` = 1, or
/// `{53f5630d-...}\Deny_Read` = 1.
fn policy_denies(root: HKEY, base: &str) -> bool {
    reg_dword(root, base, "Deny_All") == Some(1)
        || reg_dword(root, &format!(r"{base}\{REMOVABLE_DISKS}"), "Deny_Read") == Some(1)
}

/// The "Removable Storage Access" policy denies reading removable disks:
/// the machine policy (`HKLM`), or the user policy of any signed-in user
/// (`HKEY_USERS\<SID>`, loaded profiles only). Orchard volumes are visible
/// to every user, so one user's deny policy blocks mounting for all.
pub fn storage_policy_denies() -> bool {
    if policy_denies(HKEY_LOCAL_MACHINE, STORAGE_POLICY) {
        return true;
    }
    reg_subkeys(HKEY_USERS)
        .iter()
        .filter(|sid| !sid.ends_with("_Classes"))
        .any(|sid| policy_denies(HKEY_USERS, &format!(r"{sid}\{STORAGE_POLICY}")))
}

/// A policy key denies writing to removable disks: `Deny_All` = 1, or
/// `{53f5630d-...}\Deny_Write` = 1.
fn policy_denies_writing(root: HKEY, base: &str) -> bool {
    reg_dword(root, base, "Deny_All") == Some(1)
        || reg_dword(root, &format!(r"{base}\{REMOVABLE_DISKS}"), "Deny_Write") == Some(1)
}

/// The "Removable Storage Access" policy denies writing to removable
/// disks, for the machine or any signed-in user (see
/// [`storage_policy_denies`]; a writable Orchard volume is writable by
/// every user).
pub fn storage_policy_denies_writing() -> bool {
    if policy_denies_writing(HKEY_LOCAL_MACHINE, STORAGE_POLICY) {
        return true;
    }
    reg_subkeys(HKEY_USERS)
        .iter()
        .filter(|sid| !sid.ends_with("_Classes"))
        .any(|sid| policy_denies_writing(HKEY_USERS, &format!(r"{sid}\{STORAGE_POLICY}")))
}

/// Names of the direct subkeys of `key` (at most 4096).
fn reg_subkeys(key: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    for index in 0..4096u32 {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` UTF-16 units; `len` is a live in/out
        // parameter; the optional out-parameters are not requested.
        let rc = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if rc.is_err() {
            break;
        }
        out.push(String::from_utf16_lossy(
            &buf[..(len as usize).min(buf.len())],
        ));
    }
    out
}

/// A REG_DWORD value; `None` when missing or of another type.
fn reg_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
    let mut data = 0u32;
    let mut size = 4u32;
    // SAFETY: `data` holds `size` bytes; the strings are NUL-terminated.
    let rc = unsafe {
        RegGetValueW(
            root,
            &HSTRING::from(subkey),
            &HSTRING::from(value),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast()),
            Some(&mut size),
        )
    };
    rc.is_ok().then_some(data)
}

/// A REG_SZ value (`value` `None`: the default value); `None` when missing.
fn reg_string(root: HKEY, subkey: &str, value: Option<&str>) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    let value = value.map(HSTRING::from);
    let value_ptr = value
        .as_ref()
        .map_or(PCWSTR::null(), |v| PCWSTR(v.as_ptr()));
    // SAFETY: `buf` holds `size` bytes; the strings are NUL-terminated or
    // null, and `value` outlives the call.
    let rc = unsafe {
        RegGetValueW(
            root,
            &HSTRING::from(subkey),
            value_ptr,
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
    Some(
        String::from_utf16_lossy(units)
            .trim_end_matches('\0')
            .to_string(),
    )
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
    reg_string(HKEY_LOCAL_MACHINE, r"SOFTWARE\Orchard", Some("InstallDir")).map(PathBuf::from)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_icon_matching() {
        let ours = r"C:\Program Files\Orchard\orchard-drive.ico";
        assert!(is_our_icon(ours, ours));
        assert!(is_our_icon(&ours.to_uppercase(), ours));
        assert!(is_our_icon(&format!("\"{ours}\",0"), ours));
        assert!(!is_our_icon(r"C:\Windows\System32\imageres.dll,-30", ours));
        assert!(!is_our_icon(r"C:\Users\x\evil.ico", ours));
        assert!(!is_our_icon("", ours));
        assert!(!is_our_icon("", ""));
    }

    #[test]
    fn policy_queries_do_not_fail() {
        // Reads HKLM and every loaded HKEY_USERS profile.
        let denied = storage_policy_denies();
        eprintln!("removable storage policy denies: {denied}");
        assert_eq!(
            reg_dword(HKEY_LOCAL_MACHINE, r"SOFTWARE\NoSuchKeyOrchard", "x"),
            None
        );
    }
}
