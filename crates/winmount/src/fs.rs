//! WinFsp file system context over a [`Filesystem`], read-only or with
//! write access through a [`FilesystemMut`].

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{
    DirEntry, Error, FileKind, Filesystem, FilesystemMut, Metadata, NodeId, SetAttributes,
};
use unicode_normalization::UnicodeNormalization;
use winfsp::constants::FSP_FSCTL_TRANSACT_RSP_BUFFER_SIZEMAX;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext,
    ModificationDescriptor, OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, U16CStr};

use crate::names::{from_windows, new_mac_name, to_windows};

pub(crate) const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
pub(crate) const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
pub(crate) const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
pub(crate) const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
pub(crate) const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
pub(crate) const STATUS_EAS_NOT_SUPPORTED: i32 = 0xC000_004F_u32 as i32;
pub(crate) const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2_u32 as i32;
pub(crate) const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
pub(crate) const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;
pub(crate) const STATUS_FILE_CORRUPT_ERROR: i32 = 0xC000_0102_u32 as i32;
pub(crate) const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
pub(crate) const STATUS_CANNOT_DELETE: i32 = 0xC000_0121_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
pub(crate) const STATUS_DISK_FULL: i32 = 0xC000_007F_u32 as i32;
pub(crate) const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
pub(crate) const STATUS_IO_DEVICE_ERROR: i32 = 0xC000_0185_u32 as i32;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
/// `INVALID_FILE_ATTRIBUTES`: "leave the attributes alone" in SetBasicInfo.
const ATTRIBUTES_UNCHANGED: u32 = u32::MAX;
const FILE_DIRECTORY_FILE: u32 = 0x1;
/// Access rights that would change a file or directory: write/append data
/// (add file/subdirectory), write EA, delete child, write attributes,
/// DELETE, WRITE_DAC, WRITE_OWNER.
const WRITE_ACCESS: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000;
/// FILE_WRITE_DATA | FILE_APPEND_DATA: change a file's content.
const WRITE_DATA_ACCESS: u32 = 0x2 | 0x4;
/// `FspFsctlTransactCreateKind`.
const TRANSACT_CREATE_KIND: u32 = 1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;

/// `FspCleanup*` flags.
const CLEANUP_DELETE: u32 = 0x01;
const CLEANUP_SET_ALLOCATION_SIZE: u32 = 0x02;

/// Cluster size reported to Windows (allocation sizes are rounded to it).
pub(crate) const CLUSTER: u64 = 4096;
/// 100 ns intervals from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

fn status(code: i32) -> FspError {
    FspError::NTSTATUS(code)
}

fn write_protected<T>() -> winfsp::Result<T> {
    Err(status(STATUS_MEDIA_WRITE_PROTECTED))
}

/// NTSTATUS for a filesystem error.
fn vfs_status(e: &Error) -> FspError {
    status(match e {
        Error::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        Error::NotADirectory => STATUS_NOT_A_DIRECTORY,
        Error::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
        Error::Corrupt(_) => STATUS_FILE_CORRUPT_ERROR,
        Error::Unsupported(_) => STATUS_NOT_SUPPORTED,
        Error::Io(_) => STATUS_IO_DEVICE_ERROR,
        Error::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
        Error::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        Error::NoSpace => STATUS_DISK_FULL,
        Error::ReadOnly(_) => STATUS_MEDIA_WRITE_PROTECTED,
        Error::InvalidName(_) => STATUS_OBJECT_NAME_INVALID,
    })
}

fn vfs<T>(r: orchardfs_vfs::Result<T>) -> winfsp::Result<T> {
    r.map_err(|e| vfs_status(&e))
}

/// FILETIME value (100 ns since 1601) for a time; 0 when unknown.
pub(crate) fn filetime(t: Option<SystemTime>) -> u64 {
    match t.map(|t| t.duration_since(UNIX_EPOCH)) {
        Some(Ok(d)) => FILETIME_UNIX_EPOCH
            .saturating_add((d.as_nanos() / 100).min(u128::from(u64::MAX)) as u64),
        Some(Err(e)) => FILETIME_UNIX_EPOCH
            .saturating_sub((e.duration().as_nanos() / 100).min(u128::from(u64::MAX)) as u64),
        None => 0,
    }
}

/// Time for a FILETIME from a "set" request; `None` for 0 ("leave it") and
/// for -1 and -2 (stop / resume automatic time updates on this handle).
pub(crate) fn system_time(ft: u64) -> Option<SystemTime> {
    if ft == 0 || ft >= u64::MAX - 1 {
        return None;
    }
    let hundreds = |n: u64| Duration::from_nanos(n.saturating_mul(100));
    if ft >= FILETIME_UNIX_EPOCH {
        UNIX_EPOCH.checked_add(hundreds(ft - FILETIME_UNIX_EPOCH))
    } else {
        UNIX_EPOCH.checked_sub(hundreds(FILETIME_UNIX_EPOCH - ft))
    }
}

const SID_SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const SID_ADMINS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
const SID_EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

/// Binary SID for a string SID such as `S-1-5-21-1-2-3-1001`. Strict:
/// revision 1, a 48-bit authority, 1 to 15 decimal sub-authorities.
pub(crate) fn parse_sid(s: &str) -> Option<Vec<u8>> {
    let mut parts = s.strip_prefix("S-1-")?.split('-');
    let num = |p: &str| -> Option<u64> {
        if p.is_empty() || p.len() > 15 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let authority = num(parts.next()?)?;
    if authority >= 1 << 48 {
        return None;
    }
    let subs: Vec<u32> = parts
        .map(|p| num(p).and_then(|n| u32::try_from(n).ok()))
        .collect::<Option<_>>()?;
    if subs.is_empty() || subs.len() > 15 {
        return None;
    }
    let mut sid = vec![1u8, subs.len() as u8];
    sid.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in subs {
        sid.extend_from_slice(&sub.to_le_bytes());
    }
    Some(sid)
}

/// The self-relative security descriptor every file and directory of a
/// mounted volume reports. Owner and group: BUILTIN\Administrators.
/// Protected DACL:
///
/// * `owner_sid` `None`: one ACE, Everyone full access (any local user can
///   read the volume, like a USB stick; on a writable mount, also change
///   it, like a FAT-formatted stick).
/// * `owner_sid` `Some(binary SID)`: SYSTEM, Administrators and that user,
///   full access; nobody else. WinFsp enforces it on every open, so other
///   users get "access denied".
///
/// On a read-only mount (WinFsp `ReadOnlyVolume`) "full access" never
/// permits a change; it only avoids access-denied errors where Windows
/// expects "write protected".
pub(crate) fn security_descriptor(owner_sid: Option<&[u8]>) -> Vec<u8> {
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    // SE_SELF_RELATIVE | SE_DACL_PROTECTED | SE_DACL_PRESENT
    const CONTROL: u16 = 0x8000 | 0x1000 | 0x0004;
    let trustees: Vec<&[u8]> = match owner_sid {
        None => vec![&SID_EVERYONE],
        Some(user) => vec![&SID_SYSTEM, &SID_ADMINS, user],
    };
    let owner = 20u32;
    let group = owner + SID_ADMINS.len() as u32;
    let dacl = group + SID_ADMINS.len() as u32;
    let acl_size: usize = 8 + trustees.iter().map(|s| 8 + s.len()).sum::<usize>();

    let mut sd = vec![1u8, 0];
    sd.extend_from_slice(&CONTROL.to_le_bytes());
    for off in [owner, group, 0, dacl] {
        sd.extend_from_slice(&off.to_le_bytes());
    }
    sd.extend_from_slice(&SID_ADMINS);
    sd.extend_from_slice(&SID_ADMINS);
    // ACL header: revision 2, size, ACE count.
    sd.extend_from_slice(&[2, 0]);
    sd.extend_from_slice(&(acl_size as u16).to_le_bytes());
    sd.extend_from_slice(&(trustees.len() as u16).to_le_bytes());
    sd.extend_from_slice(&[0, 0]);
    for sid in trustees {
        // ACCESS_ALLOWED_ACE: type 0, flags 0, size, mask, SID.
        sd.extend_from_slice(&[0, 0]);
        sd.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
        sd.extend_from_slice(&FILE_ALL_ACCESS.to_le_bytes());
        sd.extend_from_slice(sid);
    }
    sd
}

/// Copy the descriptor into a caller buffer; `BUFFER_OVERFLOW` if too small.
fn copy_descriptor(sd: &[u8], out: Option<&mut [c_void]>) -> winfsp::Result<()> {
    let Some(out) = out else { return Ok(()) };
    if out.len() < sd.len() {
        return Err(status(STATUS_BUFFER_OVERFLOW));
    }
    // SAFETY: `out` is a live, writable buffer of `out.len()` bytes
    // (`c_void` is one byte) provided by WinFsp, at least `sd.len()` long,
    // and it cannot overlap `sd`, which this crate owns.
    unsafe { std::ptr::copy_nonoverlapping(sd.as_ptr(), out.as_mut_ptr().cast::<u8>(), sd.len()) };
    Ok(())
}

/// `path` split into its parent path and last component (`\a\b` gives
/// `\a` and `b`; the root gives `\` and an empty name).
fn split_path(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('\\');
    match path.rfind('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

/// `a` and `b` are the same path apart from letter case (and as long in
/// UTF-16, as WinFsp requires of a normalized name).
fn same_but_case(a: &str, b: &str) -> bool {
    a.encode_utf16().count() == b.encode_utf16().count() && a.to_lowercase() == b.to_lowercase()
}

/// One open file or directory. WinFsp calls in on many threads at once
/// (fine-grained locking), so changing parts use interior mutability.
pub struct Handle {
    id: NodeId,
    kind: FileKind,
    /// Last file info reported for this handle.
    info: Mutex<FileInfo>,
    /// Symlink target, served as the file's content.
    link: Option<Vec<u8>>,
    dir: DirBuffer,
    /// Something changed through this handle since the last sync.
    dirty: AtomicBool,
}

impl Handle {
    fn new(id: NodeId, kind: FileKind, info: FileInfo, link: Option<Vec<u8>>) -> Self {
        Self {
            id,
            kind,
            info: Mutex::new(info),
            link,
            dir: DirBuffer::new(),
            dirty: AtomicBool::new(false),
        }
    }

    fn info(&self) -> FileInfo {
        self.info
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_info(&self, info: &FileInfo) {
        *self.info.lock().unwrap_or_else(PoisonError::into_inner) = info.clone();
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }
}

/// The WinFsp context for one mounted volume.
pub struct OrchardFs {
    fs: Arc<dyn Filesystem>,
    /// Write access (`None`: read-only mount).
    rw: Option<Arc<dyn FilesystemMut>>,
    label: String,
    total: u64,
    free: u64,
    case_sensitive: bool,
    show_hidden: bool,
    sd: Vec<u8>,
    /// Allocation sizes programs set above the cluster-rounded file size
    /// (Windows keeps them until the last handle closes). Writable only.
    alloc: Mutex<HashMap<NodeId, u64>>,
}

struct Resolved {
    entry: DirEntry,
    /// Windows names of each path component.
    names: Vec<String>,
}

impl OrchardFs {
    pub(crate) fn new(
        fs: Arc<dyn Filesystem>,
        rw: Option<Arc<dyn FilesystemMut>>,
        label: String,
        show_hidden: bool,
        sd: Vec<u8>,
    ) -> Self {
        let info = fs.volume_info();
        Self {
            fs,
            rw,
            label,
            total: info.total_bytes,
            free: info.free_bytes,
            case_sensitive: info.case_sensitive,
            show_hidden,
            sd,
            alloc: Mutex::new(HashMap::new()),
        }
    }

    /// The writable volume, or "write protected" on a read-only mount.
    fn rw(&self) -> winfsp::Result<&dyn FilesystemMut> {
        match &self.rw {
            Some(rw) => Ok(&**rw),
            None => write_protected(),
        }
    }

    fn alloc_map(&self) -> std::sync::MutexGuard<'_, HashMap<NodeId, u64>> {
        self.alloc.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Find `win_name` (a Windows name) in directory `dir`.
    fn lookup(&self, dir: NodeId, win_name: &str) -> orchardfs_vfs::Result<Option<DirEntry>> {
        let mac = from_windows(win_name);
        if let Some(e) = self.fs.lookup(dir, &mac)? {
            return Ok(Some(e));
        }
        // A Mac name that itself contains private-use characters.
        if mac != win_name {
            if let Some(e) = self.fs.lookup(dir, win_name)? {
                return Ok(Some(e));
            }
        }
        if win_name.is_ascii() {
            return Ok(None);
        }
        // Volumes that compare names without normalizing: try the stored
        // (NFD) form, then compare with what we list.
        let nfd: String = mac.nfd().collect();
        if nfd != mac {
            if let Some(e) = self.fs.lookup(dir, &nfd)? {
                return Ok(Some(e));
            }
        }
        Ok(self
            .fs
            .read_dir(dir)?
            .into_iter()
            .find(|e| to_windows(&e.name) == win_name))
    }

    fn resolve(&self, file_name: &U16CStr) -> winfsp::Result<Resolved> {
        self.resolve_str(&file_name.to_string_lossy())
    }

    fn resolve_str(&self, path: &str) -> winfsp::Result<Resolved> {
        let parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
        let mut entry = DirEntry {
            name: String::new(),
            id: self.fs.root(),
            kind: FileKind::Directory,
        };
        let mut names = Vec::with_capacity(parts.len());
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let missing = if last {
                STATUS_OBJECT_NAME_NOT_FOUND
            } else {
                STATUS_OBJECT_PATH_NOT_FOUND
            };
            if entry.kind != FileKind::Directory {
                return Err(status(STATUS_OBJECT_PATH_NOT_FOUND));
            }
            entry = match self.lookup(entry.id, part) {
                Ok(Some(e)) => e,
                Ok(None) | Err(Error::NotFound) => return Err(status(missing)),
                Err(e) => return Err(vfs_status(&e)),
            };
            names.push(to_windows(&entry.name));
        }
        Ok(Resolved { entry, names })
    }

    /// The directory that holds the last component of `path`, which must
    /// exist ("path not found" otherwise), and that component.
    fn resolve_parent<'p>(&self, path: &'p str) -> winfsp::Result<(Resolved, &'p str)> {
        let (parent, leaf) = split_path(path);
        if leaf.is_empty() {
            return Err(status(STATUS_OBJECT_NAME_INVALID));
        }
        let dir = self.resolve_str(parent).map_err(|e| match e {
            FspError::NTSTATUS(STATUS_OBJECT_NAME_NOT_FOUND) => {
                status(STATUS_OBJECT_PATH_NOT_FOUND)
            }
            e => e,
        })?;
        if dir.entry.kind != FileKind::Directory {
            return Err(status(STATUS_OBJECT_PATH_NOT_FOUND));
        }
        Ok((dir, leaf))
    }

    fn attributes(&self, id: NodeId, kind: FileKind, hidden: bool) -> u32 {
        let mut a = match kind {
            FileKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            // On a writable volume files are writable. Symlinks and special
            // files are not, but they can be deleted, which READONLY would
            // forbid; `open` refuses to write them instead.
            _ if self.rw.is_some() => 0,
            _ => FILE_ATTRIBUTE_READONLY,
        };
        if hidden && !self.show_hidden && id != self.fs.root() {
            a |= FILE_ATTRIBUTE_HIDDEN;
        }
        a
    }

    /// File info for a node. Symlinks report their target length.
    fn file_info(&self, meta: &Metadata, link_len: Option<u64>) -> FileInfo {
        let size = match meta.kind {
            FileKind::File => meta.size,
            FileKind::Symlink => link_len.unwrap_or(meta.size),
            FileKind::Directory | FileKind::Other => 0,
        };
        let mut allocation = size.div_ceil(CLUSTER) * CLUSTER;
        if self.rw.is_some() {
            if let Some(&a) = self.alloc_map().get(&meta.id) {
                allocation = allocation.max(a);
            }
        }
        FileInfo {
            file_attributes: self.attributes(meta.id, meta.kind, meta.hidden),
            reparse_tag: 0,
            allocation_size: allocation,
            file_size: size,
            creation_time: filetime(meta.created),
            last_access_time: filetime(meta.accessed),
            last_write_time: filetime(meta.modified),
            change_time: filetime(meta.changed.or(meta.modified)),
            index_number: meta.id,
            hard_links: 0,
            ea_size: 0,
        }
    }

    /// Metadata and (for symlinks) target of a node.
    fn node_info(&self, id: NodeId) -> winfsp::Result<(Metadata, Option<Vec<u8>>, FileInfo)> {
        let meta = vfs(self.fs.metadata(id))?;
        let link = if meta.kind == FileKind::Symlink {
            Some(vfs(self.fs.read_link(id))?.into_bytes())
        } else {
            None
        };
        let info = self.file_info(&meta, link.as_ref().map(|l| l.len() as u64));
        Ok((meta, link, info))
    }

    /// Current file info of an open node (writable mounts: read again,
    /// because another handle may have changed it), stored in the handle.
    fn refresh(&self, h: &Handle) -> winfsp::Result<FileInfo> {
        if self.rw.is_none() {
            return Ok(h.info());
        }
        let meta = vfs(self.fs.metadata(h.id))?;
        let info = self.file_info(&meta, h.link.as_ref().map(|l| l.len() as u64));
        h.set_info(&info);
        Ok(info)
    }

    /// Directory entry info; falls back to the bare kind if the node's
    /// metadata can't be read, so one bad entry doesn't break the listing.
    fn entry_info(&self, e: &DirEntry) -> FileInfo {
        match self.node_info(e.id) {
            Ok((_, _, info)) => info,
            Err(_) => FileInfo {
                file_attributes: self.attributes(e.id, e.kind, false),
                index_number: e.id,
                ..FileInfo::default()
            },
        }
    }

    fn fill_dir(
        &self,
        h: &Handle,
        lock: &winfsp::filesystem::DirBufferLock<'_>,
    ) -> winfsp::Result<()> {
        let entries = vfs(self.fs.read_dir(h.id))?;
        let mut di: DirInfo = DirInfo::new();
        if h.id != self.fs.root() {
            let own = h.info();
            for dot in [".", ".."] {
                di.reset();
                *di.file_info_mut() = own.clone();
                di.set_name(dot)?;
                lock.write(&mut di)?;
            }
        }
        for e in &entries {
            let name: Vec<u16> = to_windows(&e.name).encode_utf16().collect();
            di.reset();
            // Names longer than 255 UTF-16 units can't be shown; skip them.
            if di.set_name_raw(name.as_slice()).is_err() {
                continue;
            }
            *di.file_info_mut() = self.entry_info(e);
            lock.write(&mut di)?;
        }
        Ok(())
    }

    /// Report the stored name's case on case-insensitive volumes, so
    /// Windows shows the real name. Only when the stored name differs from
    /// the requested `path` in case alone: WinFsp refuses the open
    /// (`STATUS_OBJECT_NAME_INVALID`) when a normalized name differs
    /// otherwise, e.g. a name typed decomposed (NFD) that is listed NFC.
    fn set_normalized_name(&self, path: &str, names: &[String], file_info: &mut OpenFileInfo) {
        if self.case_sensitive {
            return;
        }
        let joined = names.join("\\");
        if !same_but_case(path.trim_start_matches('\\'), &joined) {
            return;
        }
        let normalized: Vec<u16> = joined.encode_utf16().collect();
        if (normalized.len() + 1) * 2 < FSP_FSCTL_TRANSACT_RSP_BUFFER_SIZEMAX {
            file_info.set_normalized_name(&normalized, Some(u16::from(b'\\')));
        }
    }

    /// Set the Finder hidden flag from Windows attributes, when the
    /// requested HIDDEN bit differs from what this mount shows.
    fn hidden_change(&self, meta: &Metadata, attributes: u32) -> Option<bool> {
        if attributes == ATTRIBUTES_UNCHANGED || meta.id == self.fs.root() {
            return None;
        }
        let shown = self.attributes(meta.id, meta.kind, meta.hidden) & FILE_ATTRIBUTE_HIDDEN != 0;
        let wanted = attributes & FILE_ATTRIBUTE_HIDDEN != 0;
        (shown != wanted).then_some(wanted)
    }

    /// A regular file's content may be changed through this handle.
    fn writable_file(&self, h: &Handle) -> winfsp::Result<&dyn FilesystemMut> {
        let rw = self.rw()?;
        match h.kind {
            FileKind::File => Ok(rw),
            FileKind::Directory => Err(status(STATUS_FILE_IS_A_DIRECTORY)),
            FileKind::Symlink | FileKind::Other => Err(status(STATUS_ACCESS_DENIED)),
        }
    }

    /// Delete the node of `h`, now named `file_name` (Cleanup with the
    /// delete flag). Errors cannot be reported to Windows at this point.
    fn delete_on_cleanup(&self, rw: &dyn FilesystemMut, h: &Handle, file_name: &U16CStr) {
        let path = file_name.to_string_lossy();
        let Ok((dir, leaf)) = self.resolve_parent(&path) else {
            return;
        };
        // Remove by the stored name, and only if it is still this node.
        if let Ok(Some(entry)) = self.lookup(dir.entry.id, leaf) {
            if entry.id == h.id && rw.remove(dir.entry.id, &entry.name).is_ok() {
                h.mark_dirty();
            }
        }
    }
}

impl FileSystemContext for OrchardFs {
    type FileContext = Handle;

    fn get_security_by_name(
        &self,
        file_name: &U16CStr,
        security_descriptor: Option<&mut [c_void]>,
        _reparse_point_resolver: impl FnOnce(&U16CStr) -> Option<FileSecurity>,
    ) -> winfsp::Result<FileSecurity> {
        let r = self.resolve(file_name)?;
        let meta = vfs(self.fs.metadata(r.entry.id))?;
        copy_descriptor(&self.sd, security_descriptor)?;
        // READONLY is left out here on purpose: WinFsp's access check turns
        // a write request on a READONLY file into "access denied". Without
        // it the request reaches `open`, which answers "write protected" as
        // a read-only disk should. Listings and file info still carry
        // READONLY.
        Ok(FileSecurity {
            reparse: false,
            sz_security_descriptor: self.sd.len() as u64,
            attributes: self.attributes(meta.id, meta.kind, meta.hidden) & !FILE_ATTRIBUTE_READONLY,
        })
    }

    fn open(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let r = self.resolve(file_name)?;
        let (meta, link, info) = self.node_info(r.entry.id)?;
        if self.rw.is_none() {
            // SAFETY: `open` runs synchronously inside a WinFsp Create
            // request, so the operation context of this thread holds that
            // request and `Req.Create` is the active member of the request
            // union (checked through `Kind`).
            let desired = unsafe {
                self.with_operation_request(|req| {
                    if req.Kind == TRANSACT_CREATE_KIND {
                        req.Req.Create.DesiredAccess
                    } else {
                        0
                    }
                })
            }
            .unwrap_or(0);
            if desired & WRITE_ACCESS != 0 {
                return Err(status(STATUS_MEDIA_WRITE_PROTECTED));
            }
        } else if matches!(meta.kind, FileKind::Symlink | FileKind::Other)
            && granted_access & WRITE_DATA_ACCESS != 0
        {
            // Symlinks are shown as files holding the target; that content
            // is not writable.
            return Err(status(STATUS_ACCESS_DENIED));
        }
        let is_dir = meta.kind == FileKind::Directory;
        if create_options & FILE_DIRECTORY_FILE != 0 && !is_dir {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        if create_options & FILE_NON_DIRECTORY_FILE != 0 && is_dir {
            return Err(status(STATUS_FILE_IS_A_DIRECTORY));
        }
        self.set_normalized_name(&file_name.to_string_lossy(), &r.names, file_info);
        *file_info.as_mut() = info.clone();
        Ok(Handle::new(meta.id, meta.kind, info, link))
    }

    fn close(&self, _context: Handle) {}

    fn get_file_info(&self, context: &Handle, file_info: &mut FileInfo) -> winfsp::Result<()> {
        *file_info = self.refresh(context)?;
        Ok(())
    }

    fn get_security(
        &self,
        _context: &Handle,
        security_descriptor: Option<&mut [c_void]>,
    ) -> winfsp::Result<u64> {
        copy_descriptor(&self.sd, security_descriptor)?;
        Ok(self.sd.len() as u64)
    }

    fn read_directory(
        &self,
        context: &Handle,
        _pattern: Option<&U16CStr>,
        marker: DirMarker,
        buffer: &mut [u8],
    ) -> winfsp::Result<u32> {
        if context.kind != FileKind::Directory {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        // A new enumeration (no marker) rebuilds the buffer; continuations
        // read from the sorted buffer after the marker.
        match context.dir.acquire(marker.is_none(), None) {
            Ok(lock) => self.fill_dir(context, &lock)?,
            Err(FspError::NTSTATUS(0)) => {}
            Err(e) => return Err(e),
        }
        Ok(context.dir.read(marker, buffer))
    }

    fn read(&self, context: &Handle, buffer: &mut [u8], offset: u64) -> winfsp::Result<u32> {
        let size = self.refresh(context)?.file_size;
        if offset >= size {
            return Err(status(STATUS_END_OF_FILE));
        }
        let want = buffer
            .len()
            .min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        match context.kind {
            FileKind::Directory => Err(status(STATUS_INVALID_DEVICE_REQUEST)),
            FileKind::Symlink => {
                let link = context.link.as_deref().unwrap_or_default();
                let src = link
                    .get(offset as usize..offset as usize + want)
                    .unwrap_or_default();
                buffer[..src.len()].copy_from_slice(src);
                Ok(src.len() as u32)
            }
            FileKind::File | FileKind::Other => {
                let mut done = 0usize;
                while done < want {
                    let n = vfs(self.fs.read(
                        context.id,
                        offset + done as u64,
                        &mut buffer[done..want],
                    ))?;
                    if n == 0 {
                        break;
                    }
                    done += n;
                }
                Ok(done as u32)
            }
        }
    }

    fn get_volume_info(&self, out_volume_info: &mut VolumeInfo) -> winfsp::Result<()> {
        if self.rw.is_some() {
            // Free space changes with every write.
            let info = self.fs.volume_info();
            out_volume_info.total_size = info.total_bytes;
            out_volume_info.free_size = info.free_bytes;
        } else {
            out_volume_info.total_size = self.total;
            out_volume_info.free_size = self.free;
        }
        out_volume_info.set_volume_label(&self.label);
        Ok(())
    }

    // ----- changes (writable mounts only) ------------------------------------

    fn create(
        &self,
        file_name: &U16CStr,
        create_options: u32,
        _granted_access: u32,
        file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        extra_buffer: Option<&[u8]>,
        extra_buffer_is_reparse_point: bool,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let rw = self.rw()?;
        if extra_buffer.is_some() {
            // Extended attributes or a reparse point with the create.
            return Err(status(if extra_buffer_is_reparse_point {
                STATUS_NOT_SUPPORTED
            } else {
                STATUS_EAS_NOT_SUPPORTED
            }));
        }
        let path = file_name.to_string_lossy();
        let (dir, leaf) = self.resolve_parent(&path)?;
        let name = new_mac_name(leaf).map_err(|_| status(STATUS_OBJECT_NAME_INVALID))?;
        let entry = vfs(if create_options & FILE_DIRECTORY_FILE != 0 {
            rw.create_dir(dir.entry.id, &name)
        } else {
            rw.create_file(dir.entry.id, &name)
        })?;
        if file_attributes & FILE_ATTRIBUTE_HIDDEN != 0 {
            let hidden = SetAttributes {
                hidden: Some(true),
                ..SetAttributes::default()
            };
            vfs(rw.set_attributes(entry.id, &hidden))?;
        }
        let (meta, link, info) = self.node_info(entry.id)?;
        let mut names = dir.names;
        names.push(to_windows(&entry.name));
        self.set_normalized_name(&path, &names, file_info);
        *file_info.as_mut() = info.clone();
        let h = Handle::new(meta.id, meta.kind, info, link);
        h.mark_dirty();
        Ok(h)
    }

    fn overwrite(
        &self,
        context: &Handle,
        file_attributes: u32,
        replace_file_attributes: bool,
        _allocation_size: u64,
        extra_buffer: Option<&[u8]>,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let rw = self.writable_file(context)?;
        if extra_buffer.is_some() {
            return Err(status(STATUS_EAS_NOT_SUPPORTED));
        }
        vfs(rw.set_len(context.id, 0))?;
        self.alloc_map().remove(&context.id);
        context.mark_dirty();
        let wanted = file_attributes & FILE_ATTRIBUTE_HIDDEN != 0;
        if replace_file_attributes || wanted {
            let meta = vfs(self.fs.metadata(context.id))?;
            let attrs = if replace_file_attributes {
                file_attributes
            } else {
                file_attributes | FILE_ATTRIBUTE_HIDDEN
            };
            if let Some(hidden) = self.hidden_change(&meta, attrs) {
                let change = SetAttributes {
                    hidden: Some(hidden),
                    ..SetAttributes::default()
                };
                vfs(rw.set_attributes(context.id, &change))?;
            }
        }
        *file_info = self.refresh(context)?;
        Ok(())
    }

    fn write(
        &self,
        context: &Handle,
        buffer: &[u8],
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        let rw = self.writable_file(context)?;
        let size = vfs(self.fs.metadata(context.id))?.size;
        let offset = if write_to_eof { size } else { offset };
        let mut len = buffer.len();
        if constrained_io {
            // Paging I/O: never extends the file.
            if offset >= size {
                *file_info = self.refresh(context)?;
                return Ok(0);
            }
            len = len.min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        }
        let mut done = 0usize;
        while done < len {
            let n = vfs(rw.write(context.id, offset + done as u64, &buffer[done..len]))?;
            if n == 0 {
                return Err(status(STATUS_DISK_FULL));
            }
            done += n;
        }
        context.mark_dirty();
        *file_info = self.refresh(context)?;
        Ok(done as u32)
    }

    fn set_file_size(
        &self,
        context: &Handle,
        new_size: u64,
        set_allocation_size: bool,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let rw = self.writable_file(context)?;
        if set_allocation_size {
            // HFS+ has no preallocation; remember the size for Windows.
            // A smaller allocation than the file truncates it.
            if new_size < vfs(self.fs.metadata(context.id))?.size {
                vfs(rw.set_len(context.id, new_size))?;
                context.mark_dirty();
            }
            self.alloc_map().insert(context.id, new_size);
        } else {
            vfs(rw.set_len(context.id, new_size))?;
            context.mark_dirty();
        }
        *file_info = self.refresh(context)?;
        Ok(())
    }

    fn set_basic_info(
        &self,
        context: &Handle,
        file_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        _last_change_time: u64,
        file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        let rw = self.rw()?;
        let meta = vfs(self.fs.metadata(context.id))?;
        let change = SetAttributes {
            created: system_time(creation_time),
            modified: system_time(last_write_time),
            accessed: system_time(last_access_time),
            // READONLY, ARCHIVE and the like have no place on HFS+.
            hidden: self.hidden_change(&meta, file_attributes),
        };
        if change.created.is_some()
            || change.modified.is_some()
            || change.accessed.is_some()
            || change.hidden.is_some()
        {
            vfs(rw.set_attributes(context.id, &change))?;
            context.mark_dirty();
        }
        *file_info = self.refresh(context)?;
        Ok(())
    }

    fn set_delete(
        &self,
        context: &Handle,
        _file_name: &U16CStr,
        delete_file: bool,
    ) -> winfsp::Result<()> {
        self.rw()?;
        if !delete_file {
            return Ok(());
        }
        if context.id == self.fs.root() {
            return Err(status(STATUS_CANNOT_DELETE));
        }
        if context.kind == FileKind::Directory && !vfs(self.fs.read_dir(context.id))?.is_empty() {
            return Err(status(STATUS_DIRECTORY_NOT_EMPTY));
        }
        // The delete itself happens in `cleanup`.
        Ok(())
    }

    fn cleanup(&self, context: &Handle, file_name: Option<&U16CStr>, flags: u32) {
        let Some(rw) = self.rw.as_deref() else {
            return;
        };
        if flags & CLEANUP_DELETE != 0 {
            if let Some(name) = file_name {
                self.delete_on_cleanup(rw, context, name);
            }
            self.alloc_map().remove(&context.id);
        } else if flags & CLEANUP_SET_ALLOCATION_SIZE != 0 {
            self.alloc_map().remove(&context.id);
        }
        // The time flags (FspCleanupSetLastWriteTime and friends) are not
        // applied: the file system stamps the modification time on every
        // write itself, and WinFsp sets these flags even after a program
        // set the time explicitly (a copy that keeps the original's date),
        // which would overwrite that date with "now".
        // Conservative: whatever changed through this handle is made
        // durable when its last handle closes. There is no way to report
        // a failure here; the next sync or the unmount reports it.
        if context.dirty.swap(false, Ordering::AcqRel) {
            let _ = rw.sync();
        }
    }

    fn flush(&self, context: Option<&Handle>, file_info: &mut FileInfo) -> winfsp::Result<()> {
        let rw = self.rw()?;
        vfs(rw.sync())?;
        if let Some(h) = context {
            h.dirty.store(false, Ordering::Release);
            *file_info = self.refresh(h)?;
        }
        Ok(())
    }

    fn rename(
        &self,
        context: &Handle,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        let rw = self.rw()?;
        let old_path = file_name.to_string_lossy();
        let new_path = new_file_name.to_string_lossy();
        let (old_dir, old_leaf) = self.resolve_parent(&old_path)?;
        let entry = vfs(self.lookup(old_dir.entry.id, old_leaf))?
            .filter(|e| e.id == context.id)
            .ok_or_else(|| status(STATUS_OBJECT_NAME_NOT_FOUND))?;
        let (new_dir, new_leaf) = self.resolve_parent(&new_path)?;
        let new_name = new_mac_name(new_leaf).map_err(|_| status(STATUS_OBJECT_NAME_INVALID))?;
        if let Some(target) = vfs(self.lookup(new_dir.entry.id, new_leaf))? {
            if target.id != entry.id {
                if !replace_if_exists {
                    return Err(status(STATUS_OBJECT_NAME_COLLISION));
                }
                // Windows never replaces a directory by renaming over it.
                if target.kind == FileKind::Directory {
                    return Err(status(STATUS_ACCESS_DENIED));
                }
            }
        }
        vfs(rw.rename(
            old_dir.entry.id,
            &entry.name,
            new_dir.entry.id,
            &new_name,
            replace_if_exists,
        ))?;
        context.mark_dirty();
        // Renames are how programs save safely (write a temporary file,
        // rename it over the original): make it durable now, not at close.
        vfs(rw.sync())?;
        context.dirty.store(false, Ordering::Release);
        Ok(())
    }

    fn set_security(
        &self,
        _context: &Handle,
        _security_information: u32,
        _modification_descriptor: ModificationDescriptor,
    ) -> winfsp::Result<()> {
        // Mac volumes have no Windows ACLs: every item reports the one
        // descriptor of the mount. Accepted and ignored on a writable
        // mount, so that saves which copy ACLs (ReplaceFile) do not fail.
        self.rw().map(drop)
    }

    fn set_volume_label(
        &self,
        _volume_label: &U16CStr,
        _volume_info: &mut VolumeInfo,
    ) -> winfsp::Result<()> {
        self.rw()?;
        Err(status(STATUS_NOT_SUPPORTED))
    }

    fn set_reparse_point(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _buffer: &[u8],
    ) -> winfsp::Result<()> {
        self.rw()?;
        Err(status(STATUS_NOT_SUPPORTED))
    }

    fn delete_reparse_point(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _buffer: &[u8],
    ) -> winfsp::Result<()> {
        self.rw()?;
        Err(status(STATUS_NOT_SUPPORTED))
    }

    fn set_extended_attributes(
        &self,
        _context: &Handle,
        _buffer: &[u8],
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        self.rw()?;
        Err(status(STATUS_EAS_NOT_SUPPORTED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_descriptor_layout() {
        let sd = security_descriptor(None);
        assert_eq!(sd.len(), 80);
        assert_eq!(sd[0], 1);
        assert_eq!(u16::from_le_bytes([sd[2], sd[3]]), 0x9004);
        let dacl = u32::from_le_bytes(sd[16..20].try_into().unwrap()) as usize;
        assert_eq!(dacl, 52);
        assert_eq!(
            u16::from_le_bytes([sd[dacl + 2], sd[dacl + 3]]) as usize,
            sd.len() - dacl
        );
        assert_eq!(&sd[dacl + 16..], SID_EVERYONE);
    }

    /// ACEs of a descriptor built by [`security_descriptor`]: (mask, SID).
    fn aces(sd: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let dacl = u32::from_le_bytes(sd[16..20].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes([sd[dacl + 4], sd[dacl + 5]]);
        let mut off = dacl + 8;
        let mut out = Vec::new();
        for _ in 0..count {
            assert_eq!(sd[off], 0, "ACCESS_ALLOWED_ACE");
            let size = u16::from_le_bytes([sd[off + 2], sd[off + 3]]) as usize;
            let mask = u32::from_le_bytes(sd[off + 4..off + 8].try_into().unwrap());
            out.push((mask, sd[off + 8..off + size].to_vec()));
            off += size;
        }
        assert_eq!(off, sd.len());
        out
    }

    #[test]
    fn owner_only_descriptor_excludes_everyone() {
        let user = parse_sid("S-1-5-21-111-222-333-1001").unwrap();
        let sd = security_descriptor(Some(&user));
        let dacl = u32::from_le_bytes(sd[16..20].try_into().unwrap()) as usize;
        assert_eq!(
            u16::from_le_bytes([sd[dacl + 2], sd[dacl + 3]]) as usize,
            sd.len() - dacl
        );
        let sids: Vec<Vec<u8>> = aces(&sd).into_iter().map(|(_, s)| s).collect();
        assert_eq!(
            sids,
            [SID_SYSTEM.to_vec(), SID_ADMINS.to_vec(), user.clone()]
        );
        assert!(!sids.contains(&SID_EVERYONE.to_vec()));
        // Protected DACL: nothing is inherited from the drive root.
        assert_ne!(u16::from_le_bytes([sd[2], sd[3]]) & 0x1000, 0);
    }

    #[test]
    fn sid_parsing() {
        assert_eq!(parse_sid("S-1-5-18").unwrap(), SID_SYSTEM);
        assert_eq!(parse_sid("S-1-5-32-544").unwrap(), SID_ADMINS);
        assert_eq!(parse_sid("S-1-1-0").unwrap(), SID_EVERYONE);
        let u = parse_sid("S-1-5-21-4294967295-1-2-1001").unwrap();
        assert_eq!(u[1], 5);
        assert_eq!(u.len(), 8 + 5 * 4);
        for bad in [
            "",
            "S-1-5",
            "S-2-5-18",
            "S-1-5-18-",
            "S-1-5--18",
            "S-1-5-4294967296",
            "S-1-5-18)(A;;FA;;;WD)",
            "S-1-5- 18",
            "S-1-5-+18",
            "S-1-281474976710656-1",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            assert!(parse_sid(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime(None), 0);
        assert_eq!(filetime(Some(UNIX_EPOCH)), FILETIME_UNIX_EPOCH);
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1);
        assert_eq!(filetime(Some(t)), FILETIME_UNIX_EPOCH + 10_000_000);
        let before = UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(filetime(Some(before)), FILETIME_UNIX_EPOCH - 10_000_000);
    }

    #[test]
    fn filetime_back_to_system_time() {
        // 0, -1 and -2 are "leave it" / time-update control values.
        assert_eq!(system_time(0), None);
        assert_eq!(system_time(u64::MAX), None);
        assert_eq!(system_time(u64::MAX - 1), None);
        for t in [
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_700),
            UNIX_EPOCH - Duration::from_secs(86_400 * 365 * 66),
        ] {
            assert_eq!(system_time(filetime(Some(t))), Some(t));
        }
        // 1601-01-01 itself is the earliest FILETIME.
        assert!(system_time(1).is_some());
    }

    #[test]
    fn normalized_names_only_change_case() {
        assert!(same_but_case(r"dir\HELLO.txt", r"Dir\hello.txt"));
        assert!(same_but_case("caf\u{c9}", "caf\u{e9}"));
        // Typed decomposed, listed composed: not reported (WinFsp would
        // refuse the open).
        assert!(!same_but_case("cafe\u{301}", "caf\u{e9}"));
        assert!(!same_but_case("a", "b"));
    }

    #[test]
    fn paths_split_into_parent_and_name() {
        assert_eq!(split_path(r"\a\b.txt"), (r"\a", "b.txt"));
        assert_eq!(split_path(r"\b.txt"), ("", "b.txt"));
        assert_eq!(split_path(r"\dir\"), ("", "dir"));
        assert_eq!(split_path(r"\"), ("", ""));
        assert_eq!(split_path(""), ("", ""));
    }
}
