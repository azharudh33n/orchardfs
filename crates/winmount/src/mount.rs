//! Mount and unmount.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fmt;
use std::sync::Arc;

use std::os::windows::fs::OpenOptionsExt;

use orchardfs_vfs::{Filesystem, FilesystemMut, FsType};
use windows::core::{w, HSTRING, PWSTR};
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::LibraryLoader::LoadLibraryW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_ENUMERATE_SUB_KEYS, RRF_RT_REG_SZ,
};
use winfsp::host::{FileSystemHost, VolumeParams};
use winfsp::FspError;

use crate::fs::{filetime, parse_sid, security_descriptor, OrchardFs, CLUSTER};

/// How to mount a volume.
#[derive(Debug, Clone, Default)]
pub struct MountOptions {
    /// Drive letter to use. `None` picks the lowest free letter from `D:`
    /// (see [`free_drive_letters`]).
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
    /// The owner passed to [`mount_with_owner`] is not a valid string SID.
    InvalidOwner(String),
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
            Self::InvalidOwner(s) => write!(f, "{s:?} is not a valid SID"),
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

/// A mounted volume. Dropping it (or calling [`MountHandle::unmount`] or
/// [`MountHandle::close`]) removes the drive letter and stops the file
/// system; a writable volume is then synced and marked cleanly unmounted
/// ([`FilesystemMut::unmount`]).
pub struct MountHandle {
    host: FileSystemHost<OrchardFs>,
    letter: char,
    /// Write access (`None`: read-only mount).
    rw: Option<Arc<dyn FilesystemMut>>,
    closed: bool,
}

impl MountHandle {
    /// The drive letter in use, e.g. `'O'`.
    pub fn letter(&self) -> char {
        self.letter
    }

    /// Mounted with write access ([`mount_writable`]).
    pub fn writable(&self) -> bool {
        self.rw.is_some()
    }

    /// Make every change so far durable ([`FilesystemMut::sync`]), for
    /// example before the PC sleeps. Data that programs still hold in the
    /// Windows cache for open files is not included. Read-only mounts:
    /// nothing to do.
    pub fn sync(&self) -> orchardfs_vfs::Result<()> {
        match &self.rw {
            Some(rw) => rw.sync(),
            None => Ok(()),
        }
    }

    /// Unmount now, ignoring errors. See [`MountHandle::close`].
    pub fn unmount(self) {
        drop(self);
    }

    /// Unmount now and report whether a writable volume was closed
    /// cleanly. Order: ask Windows to write cached file data out (best
    /// effort), remove the drive letter, stop the file system (no more
    /// callbacks), then [`FilesystemMut::unmount`] (sync and mark the
    /// volume cleanly unmounted). Read-only mounts always succeed.
    pub fn close(mut self) -> orchardfs_vfs::Result<()> {
        self.shutdown()
    }

    fn shutdown(&mut self) -> orchardfs_vfs::Result<()> {
        if std::mem::replace(&mut self.closed, true) {
            return Ok(());
        }
        if self.rw.is_some() {
            flush_volume(self.letter);
        }
        self.host.unmount();
        self.host.stop();
        match &self.rw {
            Some(rw) => rw.unmount(),
            None => Ok(()),
        }
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        // FileSystemHost's own Drop unmounts and stops too, but only after
        // this; the writable volume must be closed once nothing calls in.
        let _ = self.shutdown();
    }
}

impl fmt::Debug for MountHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountHandle")
            .field("letter", &self.letter)
            .field("writable", &self.writable())
            .finish()
    }
}

/// `FlushFileBuffers` on the drive: WinFsp writes every cached file out to
/// the file system, then calls its flush. Best effort (opening the volume
/// for writing may be refused); open files' data otherwise stays in the
/// Windows cache when the drive goes away.
fn flush_volume(letter: char) {
    let path = format!(r"\\.\{letter}:");
    if let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(path)
    {
        let _ = f.sync_all();
    }
}

/// Free drive letters, lowest first from `D:` (as Windows assigns letters
/// to USB drives; companies map network drives from `Z:` down). A, B and C
/// are never used.
///
/// A letter counts as used when any of these has it:
///
/// * `GetLogicalDrives`: global letters (`\GLOBAL??`) and the caller's own
///   logon session.
/// * Every logon session's own drive letters (`net use`, `subst`,
///   `DefineDosDevice`): the `X:` links in `\Sessions\0\DosDevices\<LUID>`.
///   Reading these needs SYSTEM or administrator rights, so this part is
///   complete only in the service.
/// * Persistent network drive mappings of every loaded user profile
///   (`HKEY_USERS\<SID>\Network\<letter>`), also ones not reconnected yet.
///
/// Not covered: profiles of users who are not signed in (not loaded), and
/// drives that Group Policy or logon scripts map later. Those can collide;
/// the low-first order makes that unlikely.
pub fn free_drive_letters() -> Vec<char> {
    // SAFETY: GetLogicalDrives takes no arguments and only returns a bitmask.
    let used = unsafe { GetLogicalDrives() };
    let mut others = session_drive_letters();
    others.extend(persistent_network_letters());
    free_from(used, &others)
}

/// `D..=Z` without the letters in `logical` (bit 0 = A) or in `others`.
pub(crate) fn free_from(logical: u32, others: &BTreeSet<char>) -> Vec<char> {
    ('D'..='Z')
        .filter(|&c| logical & (1 << (c as u32 - 'A' as u32)) == 0 && !others.contains(&c))
        .collect()
}

/// `name` is a drive letter (`"Z"`, or `"Z:"` when `colon`); uppercased.
pub(crate) fn drive_letter_name(name: &[u16], colon: bool) -> Option<char> {
    let want = if colon { 2 } else { 1 };
    if name.len() != want || (colon && name[1] != u16::from(b':')) {
        return None;
    }
    let c = char::from_u32(u32::from(name[0]))?.to_ascii_uppercase();
    c.is_ascii_uppercase().then_some(c)
}

/// Letters of persistent network drives (`HKEY_USERS\<SID>\Network\<X>`)
/// of all loaded user profiles.
fn persistent_network_letters() -> BTreeSet<char> {
    let mut out = BTreeSet::new();
    for sid in reg_subkeys(HKEY_USERS) {
        if sid.ends_with("_Classes") {
            continue;
        }
        let mut key = HKEY::default();
        let path = HSTRING::from(format!(r"{sid}\Network"));
        // SAFETY: `path` is NUL-terminated and `key` is a live out-parameter.
        let rc =
            unsafe { RegOpenKeyExW(HKEY_USERS, &path, None, KEY_ENUMERATE_SUB_KEYS, &mut key) };
        if rc.is_err() {
            continue;
        }
        for name in reg_subkeys(key) {
            let wide: Vec<u16> = name.encode_utf16().collect();
            out.extend(drive_letter_name(&wide, false));
        }
        // SAFETY: `key` was opened above and is closed once.
        unsafe {
            let _ = RegCloseKey(key);
        }
    }
    out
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

// ----- per-logon-session DOS devices (object manager, ntdll) ---------------

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct ObjectDirectoryInformation {
    name: UnicodeString,
    type_name: UnicodeString,
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtOpenDirectoryObject(
        handle: *mut *mut c_void,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> i32;
    fn NtQueryDirectoryObject(
        handle: *mut c_void,
        buffer: *mut c_void,
        length: u32,
        return_single_entry: u8,
        restart_scan: u8,
        context: *mut u32,
        return_length: *mut u32,
    ) -> i32;
    fn NtClose(handle: *mut c_void) -> i32;
}

const DIRECTORY_QUERY: u32 = 0x0001;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

/// An open object-manager directory.
struct ObjDir(*mut c_void);

impl ObjDir {
    /// Open `name`, relative to `root` when given.
    fn open(root: Option<&ObjDir>, name: &[u16]) -> Option<Self> {
        let mut name = name.to_vec();
        let bytes = u16::try_from(name.len() * 2).ok()?;
        let us = UnicodeString {
            length: bytes,
            maximum_length: bytes,
            buffer: name.as_mut_ptr(),
        };
        let attrs = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: root.map_or(std::ptr::null_mut(), |r| r.0),
            object_name: &us,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null(),
            security_quality_of_service: std::ptr::null(),
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: `attrs`, `us` and `name` outlive the call; `handle` is a
        // live out-parameter.
        let status = unsafe { NtOpenDirectoryObject(&mut handle, DIRECTORY_QUERY, &attrs) };
        (status >= 0 && !handle.is_null()).then_some(Self(handle))
    }

    /// (name, type name) of every entry (at most 4096).
    fn entries(&self) -> Vec<(Vec<u16>, Vec<u16>)> {
        let mut out = Vec::new();
        let mut context = 0u32;
        // u64 elements for the alignment of ObjectDirectoryInformation.
        let mut buf = [0u64; 512];
        for i in 0..4096 {
            let mut returned = 0u32;
            // SAFETY: `buf` is writable for its full size; one entry is
            // returned per call; `context` and `returned` are live.
            let status = unsafe {
                NtQueryDirectoryObject(
                    self.0,
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf) as u32,
                    1,
                    u8::from(i == 0),
                    &mut context,
                    &mut returned,
                )
            };
            // Errors and STATUS_NO_MORE_ENTRIES (a warning) are negative.
            if status < 0 {
                break;
            }
            // SAFETY: on success the buffer starts with one
            // OBJECT_DIRECTORY_INFORMATION whose strings point into `buf`.
            let entry = unsafe {
                let info = &*buf.as_ptr().cast::<ObjectDirectoryInformation>();
                (unicode(&info.name), unicode(&info.type_name))
            };
            out.push(entry);
        }
        out
    }
}

impl Drop for ObjDir {
    fn drop(&mut self) {
        // SAFETY: the handle came from NtOpenDirectoryObject and is closed once.
        unsafe {
            NtClose(self.0);
        }
    }
}

/// Copy of a counted string returned by the object manager.
///
/// # Safety
/// `s.buffer` must be null or point to `s.length` readable bytes.
unsafe fn unicode(s: &UnicodeString) -> Vec<u16> {
    if s.buffer.is_null() {
        return Vec::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(s.buffer, usize::from(s.length / 2)) }.to_vec()
}

/// Drive letters defined in any logon session's own DOS device directory
/// (`\Sessions\0\DosDevices\<LUID>\X:`). Empty when the caller may not
/// read that directory (not SYSTEM or an elevated administrator).
fn session_drive_letters() -> BTreeSet<char> {
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
    let mut out = BTreeSet::new();
    let Some(root) = ObjDir::open(None, &wide(r"\Sessions\0\DosDevices")) else {
        return out;
    };
    let directory = wide("Directory");
    let link = wide("SymbolicLink");
    for (luid, kind) in root.entries() {
        if kind != directory {
            continue;
        }
        let Some(session) = ObjDir::open(Some(&root), &luid) else {
            continue;
        };
        for (name, kind) in session.entries() {
            if kind == link {
                out.extend(drive_letter_name(&name, true));
            }
        }
    }
    out
}

/// Mount `fs` read-only at a drive letter. Every local user can read it.
pub fn mount(fs: Arc<dyn Filesystem>, opts: MountOptions) -> Result<MountHandle, MountError> {
    mount_with_owner(fs, opts, None)
}

/// [`mount`], but only `owner_sid` (a string SID such as
/// `S-1-5-21-...-1001`), SYSTEM and Administrators can open files on the
/// volume; WinFsp denies everyone else. Used for unlocked encrypted
/// volumes, so a password-protected drive does not become readable by
/// every account on the PC. `None` is the same as [`mount`].
pub fn mount_with_owner(
    fs: Arc<dyn Filesystem>,
    opts: MountOptions,
    owner_sid: Option<&str>,
) -> Result<MountHandle, MountError> {
    mount_inner(fs, None, opts, owner_sid)
}

/// Mount `fs` with write access (see the crate documentation, "Writable
/// mounts"). `owner_sid` as in [`mount_with_owner`]: `None` lets every
/// local user read and change the volume, like a USB stick.
///
/// The caller owns the consent decision and must make sure nothing else
/// writes to the device. On success the returned handle owns closing the
/// volume: [`MountHandle::close`] (or drop) calls
/// [`FilesystemMut::unmount`]. On failure nothing was mounted and `fs` was
/// not unmounted; the caller closes it.
pub fn mount_writable(
    fs: Arc<dyn FilesystemMut>,
    opts: MountOptions,
    owner_sid: Option<&str>,
) -> Result<MountHandle, MountError> {
    let read: Arc<dyn Filesystem> = fs.clone();
    mount_inner(read, Some(fs), opts, owner_sid)
}

fn mount_inner(
    fs: Arc<dyn Filesystem>,
    rw: Option<Arc<dyn FilesystemMut>>,
    opts: MountOptions,
    owner_sid: Option<&str>,
) -> Result<MountHandle, MountError> {
    let owner = match owner_sid {
        Some(s) => Some(parse_sid(s).ok_or_else(|| MountError::InvalidOwner(s.to_string()))?),
        None => None,
    };
    let sd = security_descriptor(owner.as_deref());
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
        .filesystem_name(filesystem_name(info.fs_type))
        .sector_size(512)
        .sectors_per_allocation_unit((CLUSTER / 512) as u16)
        .max_component_length(255)
        .volume_creation_time(filetime(root_created))
        .volume_serial_number(serial_number(&info.uuid, &info.label))
        .case_sensitive_search(info.case_sensitive)
        .case_preserved_names(true)
        .unicode_on_disk(true)
        .persistent_acls(true)
        .named_streams(false)
        .extended_attributes(false)
        .reparse_points(false)
        .post_cleanup_when_modified_only(true);
    if rw.is_some() {
        // Conservative caching (see the crate documentation): file data is
        // flushed and purged from the Windows cache when the last handle
        // closes, and Cleanup then syncs the volume.
        params
            .read_only_volume(false)
            .file_info_timeout(WRITABLE_FILE_INFO_TIMEOUT_MS)
            .flush_and_purge_on_cleanup(true);
    } else {
        // Nothing changes behind Windows' back: cache everything.
        params.read_only_volume(true).file_info_timeout(u32::MAX);
    }

    let ctx = OrchardFs::new(fs, rw.clone(), label, opts.show_hidden, sd);
    let mut host: FileSystemHost<OrchardFs> =
        FileSystemHost::new(params, ctx).map_err(winfsp_error("create"))?;
    host.mount(format!("{letter}:"))
        .map_err(winfsp_error("mount"))?;
    host.start().map_err(winfsp_error("start"))?;
    Ok(MountHandle {
        host,
        letter,
        rw,
        closed: false,
    })
}

/// How long Windows may reuse file and directory information of a
/// writable mount before asking again (milliseconds).
pub(crate) const WRITABLE_FILE_INFO_TIMEOUT_MS: u32 = 1000;

/// File system name reported to Windows (`GetVolumeInformation`, the
/// drive's Properties). See the crate documentation for the trade-off.
pub(crate) fn filesystem_name(t: FsType) -> &'static str {
    match t {
        FsType::Apfs => "APFS",
        FsType::HfsPlus | FsType::Hfsx => "HFS+",
    }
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
    fn letters_low_first_skipping_used_and_mapped() {
        let bit = |c: char| 1u32 << (c as u32 - 'A' as u32);
        // D used globally; E and Z mapped in some user's session.
        let logical = bit('C') | bit('D');
        let mapped = BTreeSet::from(['E', 'Z']);
        let free = free_from(logical, &mapped);
        assert_eq!(free.first(), Some(&'F'));
        assert_eq!(free.last(), Some(&'Y'));
        for c in ['A', 'B', 'C', 'D', 'E', 'Z'] {
            assert!(!free.contains(&c), "{c}");
        }
        assert!(free.windows(2).all(|w| w[0] < w[1]), "ascending");
        // Nothing in use: A-C still never offered.
        assert_eq!(free_from(0, &BTreeSet::new()).first(), Some(&'D'));
        assert!(free_from(0x03FF_FFFF, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn drive_letter_names() {
        let w = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
        assert_eq!(drive_letter_name(&w("Z:"), true), Some('Z'));
        assert_eq!(drive_letter_name(&w("m:"), true), Some('M'));
        assert_eq!(drive_letter_name(&w("Z"), true), None);
        assert_eq!(drive_letter_name(&w("Global"), true), None);
        assert_eq!(drive_letter_name(&w("1:"), true), None);
        assert_eq!(drive_letter_name(&w("z"), false), Some('Z'));
        assert_eq!(drive_letter_name(&w("ZZ"), false), None);
        assert_eq!(drive_letter_name(&w("\u{e9}"), false), None);
    }

    #[test]
    fn real_file_system_names() {
        assert_eq!(filesystem_name(FsType::Apfs), "APFS");
        assert_eq!(filesystem_name(FsType::HfsPlus), "HFS+");
        assert_eq!(filesystem_name(FsType::Hfsx), "HFS+");
    }

    #[test]
    fn session_and_network_enumeration() {
        // Unelevated, the session part sees nothing; as SYSTEM or elevated
        // it lists other sessions' letters. Either way: letters only.
        let s = session_drive_letters();
        assert!(s.iter().all(char::is_ascii_uppercase), "{s:?}");
        let n = persistent_network_letters();
        assert!(n.iter().all(char::is_ascii_uppercase), "{n:?}");
        eprintln!("session letters {s:?}, persistent network letters {n:?}");
    }

    #[test]
    fn object_directory_listing_finds_global_drive_letters() {
        // \GLOBAL?? is readable by every user and holds the system drive.
        let w = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };
        let dir = ObjDir::open(None, &w(r"\GLOBAL??")).expect("open \\GLOBAL??");
        let entries = dir.entries();
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let c = system.chars().next().unwrap().to_ascii_uppercase();
        assert!(
            entries.iter().any(|(name, kind)| {
                drive_letter_name(name, true) == Some(c) && *kind == w("SymbolicLink")
            }),
            "{} entries, no {c}:",
            entries.len()
        );
    }

    #[test]
    fn free_letters_exclude_system_drive() {
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let c = system.chars().next().unwrap().to_ascii_uppercase();
        assert!(!free_drive_letters().contains(&c));
    }
}
