//! Safe file access in the service's data folder (review finding B1).
//!
//! The data folder (`%ProgramData%\Orchard`) is written by a LocalSystem
//! service. Under `%ProgramData%` standard users can create folders and
//! files, and plain path-based writes follow junctions and symbolic links,
//! which would turn any SYSTEM write into an arbitrary file write. So every
//! access here:
//!
//! 1. creates a missing folder with a protected DACL ([`protected_sddl`]:
//!    SYSTEM, Administrators and the account running this process full
//!    control, Users read only, nothing inherited);
//! 2. opens the folder itself with `FILE_FLAG_OPEN_REPARSE_POINT` and
//!    refuses a reparse point (junction, symbolic link, mount point);
//! 3. requires its owner to be SYSTEM, Administrators or the account running
//!    this process, and that no other account may change it (add files or
//!    folders, delete, `WRITE_DAC`, `WRITE_OWNER`, ...). With a trusted
//!    owner a bad DACL is replaced by the protected one; with any other
//!    owner the folder is refused;
//! 4. keeps that folder handle open, without `FILE_SHARE_DELETE`, while it
//!    works in the folder, so the folder cannot be renamed or swapped
//!    meanwhile;
//! 5. writes a file by creating a new temporary file (`CREATE_NEW` +
//!    `FILE_FLAG_OPEN_REPARSE_POINT`, fresh name) and renaming that open
//!    handle over the target (`NtSetInformationFile(FileRenameInformation)`,
//!    `ReplaceIfExists`, `RootDirectory` = the verified folder handle, a
//!    bare file name; no path is looked up). A
//!    rename replaces a directory entry; it never writes through a link
//!    that someone planted under the target name;
//! 6. reads, and appends to, only regular files (no reparse point, not a
//!    directory) owned by a trusted account; appends also need exactly one
//!    hard link, so a planted hard link to another file is never extended.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use windows::core::HSTRING;
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HLOCAL};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    GetAce, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileAttributeTagInfo, FileDispositionInfo, FlushFileBuffers,
    GetFileInformationByHandle, GetFileInformationByHandleEx, ReOpenFile,
    SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, CREATE_NEW, DELETE, FILE_APPEND_DATA,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
    OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
};

use crate::winsec::{self, SecurityDescriptor, ADMINS_SID, SYSTEM_SID};

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const GENERIC_WRITE: u32 = 0x4000_0000;
const INHERIT_ONLY_ACE: u8 = 0x8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;

/// Rights that let a holder change a folder or what is in it: add file
/// (write data), add subfolder (append), write EA, delete child, write
/// attributes, DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_ALL,
/// GENERIC_WRITE.
const CHANGE_RIGHTS: u32 = 0x2
    | 0x4
    | 0x10
    | 0x40
    | 0x100
    | 0x1_0000
    | 0x4_0000
    | 0x8_0000
    | 0x0200_0000
    | 0x1000_0000
    | 0x4000_0000;

/// Placeholder SIDs that grant nothing on the object itself: CREATOR OWNER,
/// CREATOR GROUP. OWNER RIGHTS (S-1-3-4) means the owner, which is trusted
/// by the time ACEs are checked.
const NO_EFFECT_SIDS: [&str; 3] = ["S-1-3-0", "S-1-3-1", "S-1-3-4"];

/// Protected DACL for the data folder and everything created in it.
/// `me`: the account running this process (SYSTEM for the service; the
/// developer in console mode and tests, who must be able to write there).
pub fn protected_sddl(me: &str) -> String {
    // 0x1200a9: read, list, traverse, read attributes and permissions.
    let mut s = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)".to_string();
    if me != SYSTEM_SID && me != ADMINS_SID {
        s.push_str(&format!("(A;OICI;FA;;;{me})"));
    }
    s
}

fn wide(p: &Path) -> HSTRING {
    HSTRING::from(p.as_os_str())
}

fn denied(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

/// `CreateFileW` that never follows a reparse point.
fn open_no_follow(
    path: &Path,
    access: u32,
    share: FILE_SHARE_MODE,
    disposition: windows::Win32::Storage::FileSystem::FILE_CREATION_DISPOSITION,
    extra_flags: windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES,
) -> io::Result<OwnedHandle> {
    // SAFETY: `path` is NUL-terminated; no security attributes or template.
    let h = unsafe {
        CreateFileW(
            &wide(path),
            access,
            share,
            None,
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT | extra_flags,
            None,
        )
    }
    .map_err(io_error)?;
    // SAFETY: a fresh handle owned by nobody else.
    Ok(unsafe { winsec::own(h) })
}

/// A Win32 error as an `io::Error` with its Win32 code, so that
/// `kind()` (NotFound, ...) and `raw_os_error()` work.
fn io_error(e: windows::core::Error) -> io::Error {
    let hr = e.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        io::Error::from_raw_os_error((hr & 0xFFFF) as i32)
    } else {
        io::Error::other(e)
    }
}

/// File attributes of an open handle (reparse points included).
fn attributes(h: &OwnedHandle) -> io::Result<u32> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: `info` is a live, correctly sized out-buffer.
    unsafe {
        GetFileInformationByHandleEx(
            winsec::handle(h),
            FileAttributeTagInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }?;
    Ok(info.FileAttributes)
}

/// Owner SID, and the SIDs (other than `trusted` and placeholders) that
/// the DACL lets change the object. `None` in the second place: no DACL
/// (everyone has full access).
fn inspect(h: &OwnedHandle, trusted: &[&str]) -> io::Result<(String, Option<Vec<String>>)> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle has READ_CONTROL; the out-parameters are live and
    // point into `sd`, which is freed below.
    let rc = unsafe {
        GetSecurityInfo(
            winsec::handle(h),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
    };
    if rc.is_err() {
        return Err(io::Error::from_raw_os_error(rc.0 as i32));
    }
    let result = (|| {
        // SAFETY: `owner` points into `sd`, which is alive.
        let owner = unsafe { winsec::sid_string(owner) }?;
        if dacl.is_null() {
            return Ok((owner, None));
        }
        // SAFETY: `dacl` points to a valid ACL inside `sd`.
        let count = unsafe { (*dacl).AceCount };
        let mut writers = Vec::new();
        for i in 0..u32::from(count) {
            let mut ace = std::ptr::null_mut();
            // SAFETY: `i` is below the ACE count.
            unsafe { GetAce(dacl, i, &mut ace) }?;
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            if header.AceFlags & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            // SAFETY: allowed ACEs have the mask right after the header.
            let mask = unsafe { *ace.cast::<u8>().add(4).cast::<u32>() };
            if mask & CHANGE_RIGHTS == 0 {
                continue;
            }
            match header.AceType {
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                    // SAFETY: these ACE types hold the SID at offset 8.
                    let sid = unsafe { winsec::sid_string(PSID(ace.cast::<u8>().add(8).cast())) }?;
                    if !trusted.contains(&sid.as_str()) && !NO_EFFECT_SIDS.contains(&sid.as_str()) {
                        writers.push(sid);
                    }
                }
                // Object ACEs have a variable layout; not expected on a
                // file system object. Treat as untrusted.
                ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                    writers.push("<object ACE>".into());
                }
                _ => {}
            }
        }
        Ok((owner, Some(writers)))
    })();
    // SAFETY: `sd` came from GetSecurityInfo (LocalAlloc) and is freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    result
}

fn trusted_sids(me: &str) -> [&str; 3] {
    [SYSTEM_SID, ADMINS_SID, me]
}

/// A verified data folder (see the module documentation). The handle pins
/// the folder while this value lives.
pub struct Dir {
    handle: OwnedHandle,
    path: PathBuf,
    me: String,
}

impl Dir {
    /// Create (with the protected ACL) or open and verify `path`.
    pub fn open(path: &Path) -> io::Result<Self> {
        let me = winsec::current_user_sid()?;
        let sd = SecurityDescriptor::from_sddl(&protected_sddl(&me))?;
        let sa = sd.attributes();
        // SAFETY: `path` is NUL-terminated; `sa` and `sd` outlive the call.
        match unsafe { CreateDirectoryW(&wide(path), Some(&sa)) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {}
            Err(e) => return Err(e.into()),
        }
        let handle = open_no_follow(
            path,
            (READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
        )?;
        let attrs = attributes(&handle)?;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied(format!(
                "{} is a junction or link, not a folder",
                path.display()
            )));
        }
        if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(denied(format!("{} is not a folder", path.display())));
        }
        let trusted = trusted_sids(&me);
        let (owner, writers) = inspect(&handle, &trusted)?;
        if !trusted.contains(&owner.as_str()) {
            return Err(denied(format!(
                "{} is owned by {owner}, not by SYSTEM or Administrators",
                path.display()
            )));
        }
        if writers.as_ref().is_none_or(|w| !w.is_empty()) {
            // Trusted owner, unsafe DACL (for example inherited from
            // %ProgramData%): replace it with the protected one.
            // SAFETY: re-opens the same object (no path lookup) for WRITE_DAC.
            let h = unsafe {
                ReOpenFile(
                    winsec::handle(&handle),
                    (WRITE_DAC | READ_CONTROL).0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                )
            }?;
            // SAFETY: fresh handle.
            let writable = unsafe { winsec::own(h) };
            // SAFETY: `dacl` points into `sd`, alive for the call.
            let rc = unsafe {
                SetSecurityInfo(
                    winsec::handle(&writable),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(sd.dacl()?),
                    None,
                )
            };
            if rc.is_err() {
                return Err(io::Error::from_raw_os_error(rc.0 as i32));
            }
            let (_, writers) = inspect(&handle, &trusted)?;
            if writers.as_ref().is_none_or(|w| !w.is_empty()) {
                return Err(denied(format!(
                    "{} stays writable by {writers:?}",
                    path.display()
                )));
            }
            tracing::info!("{}: replaced an unsafe ACL", path.display());
        }
        Ok(Self {
            handle,
            path: path.to_path_buf(),
            me,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn child(&self, name: &str) -> io::Result<PathBuf> {
        let ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !ok || name == "." || name.starts_with("..") {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad file name"));
        }
        Ok(self.path.join(name))
    }

    /// Check an open file: regular, and owned by a trusted account. With
    /// `single_link`, also exactly one hard link.
    fn check_file(&self, h: &OwnedHandle, name: &str, single_link: bool) -> io::Result<()> {
        let attrs = attributes(h)?;
        if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(denied(format!("{name} is not a regular file")));
        }
        if single_link {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: `info` is a live out-buffer.
            unsafe { GetFileInformationByHandle(winsec::handle(h), &mut info) }?;
            if info.nNumberOfLinks != 1 {
                return Err(denied(format!("{name} has {} links", info.nNumberOfLinks)));
            }
        }
        let (owner, _) = inspect(h, &trusted_sids(&self.me))?;
        if !trusted_sids(&self.me).contains(&owner.as_str()) {
            return Err(denied(format!("{name} is owned by {owner}")));
        }
        Ok(())
    }

    /// Contents of `name`, `None` when it does not exist. At most `max`
    /// bytes are accepted.
    pub fn read_file(&self, name: &str, max: u64) -> io::Result<Option<Vec<u8>>> {
        let path = self.child(name)?;
        let h = match open_no_follow(
            &path,
            (FILE_GENERIC_READ | READ_CONTROL).0,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        self.check_file(&h, name, false)?;
        let mut file = File::from(h);
        let mut data = Vec::new();
        (&mut file).take(max + 1).read_to_end(&mut data)?;
        if data.len() as u64 > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} is larger than {max} bytes"),
            ));
        }
        Ok(Some(data))
    }

    /// Replace `name` with `data` (temporary file, then rename by handle).
    pub fn replace_file(&self, name: &str, data: &[u8]) -> io::Result<()> {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        self.child(name)?;
        let mut last = None;
        for _ in 0..8 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let tmp = format!("{name}.{}-{nanos:x}-{n}.tmp", std::process::id());
            let h = match open_no_follow(
                &self.child(&tmp)?,
                GENERIC_WRITE | (DELETE | SYNCHRONIZE | READ_CONTROL).0,
                FILE_SHARE_MODE(0),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
            ) {
                Ok(h) => h,
                Err(e) if e.raw_os_error() == Some(ERROR_FILE_EXISTS.0 as i32) => {
                    last = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let result = (|| {
                let mut file = File::from(h.try_clone()?);
                file.write_all(data)?;
                // SAFETY: valid handle.
                unsafe { FlushFileBuffers(winsec::handle(&h)) }?;
                self.rename(&h, name)
            })();
            if result.is_err() {
                delete_on_close(&h);
            }
            return result;
        }
        Err(last.unwrap_or_else(|| io::Error::other("no temporary file name")))
    }

    /// Open `name` for appending, creating it if missing. A file that is not
    /// a regular single-link file owned by a trusted account is replaced by
    /// an empty one first.
    pub fn open_append(&self, name: &str) -> io::Result<File> {
        let path = self.child(name)?;
        for attempt in 0..2 {
            let h = open_no_follow(
                &path,
                (FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | DELETE | SYNCHRONIZE).0,
                // Let administrators read the log while the service runs.
                // The ACL still gives standard users read access only.
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
            );
            let checked = h.and_then(|h| self.check_file(&h, name, true).map(|()| h));
            match checked {
                Ok(h) => return Ok(File::from(h)),
                Err(e) if attempt == 0 => {
                    tracing::warn!("{}: {e}; replacing it", path.display());
                    self.replace_file(name, b"")?;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Rename the open file `file` (opened with DELETE access) to `name` in
    /// this folder, replacing an existing entry.
    pub fn rename_file(&self, file: &File, name: &str) -> io::Result<()> {
        self.child(name)?;
        // SAFETY: `file` owns a valid handle for the duration of the call;
        // the borrowed OwnedHandle is not dropped (ManuallyDrop).
        let h = std::mem::ManuallyDrop::new(unsafe {
            OwnedHandle::from_raw_handle(file.as_raw_handle())
        });
        self.rename(&h, name)
    }

    fn rename(&self, h: &OwnedHandle, name: &str) -> io::Result<()> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let size = RENAME_NAME_OFFSET + units.len() * 2;
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr().cast::<u8>();
        let mut iosb = [0usize; 2];
        // SAFETY: `buf` is 8-byte aligned and holds a FILE_RENAME_INFORMATION
        // header (ReplaceIfExists at 0, RootDirectory at 8, FileNameLength
        // at 16, FileName at 20) plus the name; `iosb` is an
        // IO_STATUS_BLOCK; both outlive the synchronous call.
        let status = unsafe {
            *info = 1;
            *info.add(8).cast::<isize>() = self.handle.as_raw_handle() as isize;
            *info.add(16).cast::<u32>() = (units.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                units.as_ptr().cast::<u8>(),
                info.add(RENAME_NAME_OFFSET),
                units.len() * 2,
            );
            NtSetInformationFile(
                h.as_raw_handle(),
                iosb.as_mut_ptr().cast(),
                info.cast(),
                size as u32,
                FILE_RENAME_INFORMATION_CLASS,
            )
        };
        if status < 0 {
            // SAFETY: plain status conversion.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }
}

/// `FileRenameInformation`.
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
/// Offset of `FileName` in `FILE_RENAME_INFORMATION` (64-bit).
const RENAME_NAME_OFFSET: usize = 20;

// The Win32 wrapper (`SetFileInformationByHandle`) resolves a relative
// rename target against the current directory and drops `RootDirectory`,
// so the rename relative to the verified folder handle uses the native call.
#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtSetInformationFile(
        handle: *mut std::ffi::c_void,
        io_status: *mut std::ffi::c_void,
        info: *const std::ffi::c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

/// Mark an open file (opened with DELETE access) for deletion.
fn delete_on_close(h: &OwnedHandle) {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `info` is a live, correctly sized buffer.
    let _ = unsafe {
        SetFileInformationByHandle(
            winsec::handle(h),
            FileDispositionInfo,
            (&raw const info).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::windows::fs::symlink_dir;

    fn temp(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("orchard-securedir-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_protected_folder_and_round_trips() {
        let path = temp("create");
        let dir = Dir::open(&path).unwrap();
        assert_eq!(dir.read_file("a.json", 100).unwrap(), None);
        dir.replace_file("a.json", b"one").unwrap();
        dir.replace_file("a.json", b"two").unwrap();
        assert_eq!(dir.read_file("a.json", 100).unwrap().unwrap(), b"two");
        assert!(dir.read_file("a.json", 2).is_err(), "size cap");
        // No temporary files left behind.
        let names: Vec<_> = fs::read_dir(&path)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, ["a.json"]);
        // The folder's DACL is protected and grants Users no write access.
        let (_, writers) = inspect(&dir.handle, &trusted_sids(&dir.me)).unwrap();
        assert_eq!(writers, Some(vec![]));
        let acl = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        let acl = String::from_utf8_lossy(&acl.stdout);
        assert!(!acl.contains("(I)"), "nothing inherited: {acl}");
        drop(dir);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn rejects_bad_names() {
        let path = temp("names");
        let dir = Dir::open(&path).unwrap();
        for bad in ["", ".", "..", "../x", r"..\x", "a/b", r"a\b", "C:x", "x:y"] {
            assert!(dir.replace_file(bad, b"x").is_err(), "{bad}");
        }
        drop(dir);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn folder_that_is_a_link_is_refused() {
        let path = temp("link");
        let target = temp("link-target");
        fs::create_dir_all(&target).unwrap();
        // Symbolic links need developer mode or elevation; a junction needs
        // neither, so try a junction through `mklink /J`.
        let made = symlink_dir(&target, &path).is_ok()
            || std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&path)
                .arg(&target)
                .output()
                .is_ok_and(|o| o.status.success());
        assert!(made, "could not create a junction");
        let err = Dir::open(&path).err().expect("a link must be refused");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(
            fs::read_dir(&target).unwrap().next().is_none(),
            "nothing written through the link"
        );
        let _ = fs::remove_dir(&path);
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn planted_file_link_is_replaced_not_followed() {
        let path = temp("plant");
        let outside = temp("plant-outside");
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"precious").unwrap();
        let dir = Dir::open(&path).unwrap();
        // A hard link named like our log file, pointing outside.
        fs::hard_link(&victim, path.join("service.log")).unwrap();
        let mut log = dir.open_append("service.log").unwrap();
        log.write_all(b"log line").unwrap();
        drop(log);
        assert_eq!(
            fs::read(&victim).unwrap(),
            b"precious",
            "not appended through the link"
        );
        assert_eq!(fs::read(path.join("service.log")).unwrap(), b"log line");
        // replace_file over a hard link replaces the entry only.
        fs::remove_file(path.join("service.log")).unwrap();
        fs::hard_link(&victim, path.join("state.json")).unwrap();
        dir.replace_file("state.json", b"{}").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert_eq!(fs::read(path.join("state.json")).unwrap(), b"{}");
        drop(dir);
        fs::remove_dir_all(&path).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn rename_open_file() {
        let path = temp("rename");
        let dir = Dir::open(&path).unwrap();
        let mut f = dir.open_append("service.log").unwrap();
        f.write_all(b"old").unwrap();
        dir.rename_file(&f, "service.log.1").unwrap();
        drop(f);
        assert_eq!(fs::read(path.join("service.log.1")).unwrap(), b"old");
        assert!(!path.join("service.log").exists());
        drop(dir);
        fs::remove_dir_all(&path).unwrap();
    }

    #[test]
    fn sddl_adds_the_developer_only_when_not_system() {
        assert!(!protected_sddl(SYSTEM_SID).contains("S-1-5-18"));
        assert!(
            protected_sddl("S-1-5-21-1-2-3-1001").ends_with("(A;OICI;FA;;;S-1-5-21-1-2-3-1001)")
        );
        assert!(protected_sddl(SYSTEM_SID).starts_with("D:P("), "protected");
    }
}
