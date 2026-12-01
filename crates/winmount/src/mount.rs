//! Mount and unmount.

use std::fmt;
use std::sync::Arc;

use orchardfs_vfs::Filesystem;
use windows::core::{w, HSTRING};
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::FspError;

use crate::fs::{filetime, OrchardFs, CLUSTER};

/// How to mount a volume.
#[derive(Debug, Clone, Default)]
pub struct MountOptions {
    /// Drive letter to use. `None` picks the highest free letter.
    pub letter: Option<char>,
    /// Volume label shown in Explorer. `None` uses the volume's own name.
    pub label: Option<String>,
    /// Show hidden Mac files as normal files (no `FILE_ATTRIBUTE_HIDDEN`).
    pub show_hidden: bool,
}

/// Why a mount failed.
#[derive(Debug)]
pub enum MountError {
    /// `winfsp-x64.dll` could not be loaded.
    WinFspNotInstalled,
    InvalidLetter(char),
    LetterInUse(char),
    NoFreeLetter,
    /// A WinFsp call failed with this NTSTATUS.
    WinFsp {
        op: &'static str,
        status: u32,
    },
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WinFspNotInstalled => write!(
                f,
                "WinFsp is not installed. Install WinFsp 2.2 or later from https://winfsp.dev/rel/ and try again"
            ),
            Self::InvalidLetter(c) => write!(f, "'{c}' is not a drive letter (use A-Z)"),
            Self::LetterInUse(c) => write!(f, "drive {c}: is already in use"),
            Self::NoFreeLetter => write!(f, "no free drive letter"),
            Self::WinFsp { op, status } => write!(f, "WinFsp {op} failed (NTSTATUS {status:#010x})"),
        }
    }
}

impl std::error::Error for MountError {}

fn winfsp_error<E: Into<FspError>>(op: &'static str) -> impl Fn(E) -> MountError {
    move |e| MountError::WinFsp {
        op,
        status: e.into().to_ntstatus() as u32,
    }
}

/// A mounted volume. Dropping it (or calling [`MountHandle::unmount`])
/// removes the drive letter and stops the file system.
pub struct MountHandle {
    host: FileSystemHost<OrchardFs>,
    letter: char,
}

impl MountHandle {
    /// The drive letter in use, e.g. `'O'`.
    pub fn letter(&self) -> char {
        self.letter
    }

    /// Unmount now.
    pub fn unmount(self) {
        drop(self);
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        // FileSystemHost's own Drop also does this; being explicit keeps the
        // order (unmount, then stop) obvious.
        self.host.unmount();
        self.host.stop();
    }
}

impl fmt::Debug for MountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountHandle")
            .field("letter", &self.letter)
            .finish()
    }
}

/// Free drive letters, highest first (Z, Y, ...). A and B are never used.
pub fn free_drive_letters() -> Vec<char> {
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bitmask.
    let used = unsafe { GetLogicalDrives() };
    ('C'..='Z')
        .rev()
        .filter(|&c| used & (1 << (c as u32 - 'A' as u32)) == 0)
        .collect()
}

/// Mount `fs` read-only at a drive letter.
pub fn mount(fs: Arc<dyn Filesystem>, opts: MountOptions) -> Result<MountHandle, MountError> {
    init_winfsp()?;
    let letter = match opts.letter {
        Some(c) => {
            let c = c.to_ascii_uppercase();
            if !c.is_ascii_uppercase() {
                return Err(MountError::InvalidLetter(c));
            }
            if !free_drive_letters().contains(&c) {
                return Err(MountError::LetterInUse(c));
            }
            c
        }
        None => *free_drive_letters()
            .first()
            .ok_or(MountError::NoFreeLetter)?,
    };

    let info = fs.volume_info();
    let label = opts.label.clone().unwrap_or_else(|| info.label.clone());
    let root_created = fs.metadata(fs.root()).ok().and_then(|m| m.created);
    let mut params = VolumeParams::new();
    params
        .filesystem_name("NTFS")
        .sector_size(512)
        .sectors_per_allocation_unit((CLUSTER / 512) as u16)
        .max_component_length(255)
        .volume_creation_time(filetime(root_created))
        .volume_serial_number(serial_number(&info.uuid, &info.label))
        .file_info_timeout(u32::MAX)
        .case_sensitive_search(info.case_sensitive)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(true)
        .read_only_volume(true)
        .post_cleanup_when_modified_only(true);

    let ctx = OrchardFs::new(fs, label, opts.show_hidden);
    let mut host: FileSystemHost<OrchardFs> =
        FileSystemHost::new(params, ctx).map_err(winfsp_error("create"))?;
    host.mount(format!("{letter}:"))
        .map_err(winfsp_error("mount"))?;
    host.start().map_err(winfsp_error("start"))?;
    Ok(MountHandle { host, letter })
}

/// Stable 32-bit serial from the volume UUID, or from the label (FNV-1a).
fn serial_number(uuid: &Option<[u8; 16]>, label: &str) -> u32 {
    match uuid {
        Some(u) => u32::from_le_bytes([u[0], u[1], u[2], u[3]]),
        None => label.bytes().fold(0x811c_9dc5u32, |h, b| {
            (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
        }),
    }
}

const DLL_NAME: &str = if cfg!(target_arch = "aarch64") {
    "winfsp-a64.dll"
} else if cfg!(target_arch = "x86") {
    "winfsp-x86.dll"
} else {
    "winfsp-x64.dll"
};

/// WinFsp's install directory from the registry, if WinFsp is installed.
fn install_dir() -> Option<String> {
    let mut buf = [0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: `buf` and `size` are live for the call and `size` holds the
    // buffer size in bytes, so the API writes at most that many bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\WOW6432Node\\WinFsp"),
            w!("InstallDir"),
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
    Some(s.trim_end_matches('\0').to_string())
}

/// Load the WinFsp DLL from its install directory (it is not on `PATH`),
/// then let `winfsp` resolve its delay-loaded imports against it.
fn init_winfsp() -> Result<(), MountError> {
    if let Some(dir) = install_dir() {
        let path = HSTRING::from(format!("{}\\bin\\{DLL_NAME}", dir.trim_end_matches('\\')));
        // SAFETY: `path` is a valid NUL-terminated wide string. Loading the
        // WinFsp DLL runs only its own initialization. Failure is handled
        // by winfsp_init below.
        let _ = unsafe { LoadLibraryW(&path) };
    }
    winfsp::winfsp_init()
        .map(|_| ())
        .map_err(|_| MountError::WinFspNotInstalled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_is_stable() {
        assert_eq!(
            serial_number(&Some([1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), "x"),
            0x0403_0201
        );
        assert_eq!(
            serial_number(&None, "ORCHARD"),
            serial_number(&None, "ORCHARD")
        );
        assert_ne!(serial_number(&None, "A"), serial_number(&None, "B"));
    }

    #[test]
    fn free_letters_exclude_system_drive() {
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let c = system.chars().next().unwrap().to_ascii_uppercase();
        assert!(!free_drive_letters().contains(&c));
    }
}
