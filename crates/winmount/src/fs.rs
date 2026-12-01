//! WinFsp file system context over a read-only [`Filesystem`].

use std::ffi::c_void;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{DirEntry, Error, FileKind, Filesystem, Metadata, NodeId};
use unicode_normalization::UnicodeNormalization;
use winfsp::constants::FSP_FSCTL_TRANSACT_RSP_BUFFER_SIZEMAX;
use winfsp::filesystem::{
    DirBuffer, DirInfo, DirMarker, FileInfo, FileSecurity, FileSystemContext,
    ModificationDescriptor, OpenFileInfo, VolumeInfo, WideNameInfo,
};
use winfsp::{FspError, U16CStr};

use crate::names::{from_windows, to_windows};

pub(crate) const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
pub(crate) const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
pub(crate) const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
pub(crate) const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
pub(crate) const STATUS_MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2_u32 as i32;
pub(crate) const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
pub(crate) const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BB_u32 as i32;
pub(crate) const STATUS_FILE_CORRUPT_ERROR: i32 = 0xC000_0102_u32 as i32;
pub(crate) const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
pub(crate) const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
pub(crate) const STATUS_DISK_FULL: i32 = 0xC000_007F_u32 as i32;
pub(crate) const STATUS_DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
pub(crate) const STATUS_IO_DEVICE_ERROR: i32 = 0xC000_0185_u32 as i32;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_DIRECTORY_FILE: u32 = 0x1;
/// Access rights that would change a file or directory: write/append data
/// (add file/subdirectory), write EA, delete child, write attributes,
/// DELETE, WRITE_DAC, WRITE_OWNER.
const WRITE_ACCESS: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000;
/// `FspFsctlTransactCreateKind`.
const TRANSACT_CREATE_KIND: u32 = 1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;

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
///   read the volume, like a USB stick).
/// * `owner_sid` `Some(binary SID)`: SYSTEM, Administrators and that user,
///   full access; nobody else. WinFsp enforces it on every open, so other
///   users get "access denied".
///
/// The volume is read-only (WinFsp `ReadOnlyVolume`), so "full access"
/// never permits a change; it only avoids access-denied errors where
/// Windows expects "write protected".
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

/// One open file or directory.
pub struct Handle {
    id: NodeId,
    kind: FileKind,
    info: FileInfo,
    /// Symlink target, served as the file's content.
    link: Option<Vec<u8>>,
    dir: DirBuffer,
}

/// The WinFsp context for one mounted volume.
pub struct OrchardFs {
    fs: Arc<dyn Filesystem>,
    label: String,
    total: u64,
    free: u64,
    case_sensitive: bool,
    show_hidden: bool,
    sd: Vec<u8>,
}

struct Resolved {
    entry: DirEntry,
    /// Windows names of each path component.
    names: Vec<String>,
}

impl OrchardFs {
    pub(crate) fn new(
        fs: Arc<dyn Filesystem>,
        label: String,
        show_hidden: bool,
        sd: Vec<u8>,
    ) -> Self {
        let info = fs.volume_info();
        Self {
            fs,
            label,
            total: info.total_bytes,
            free: info.free_bytes,
            case_sensitive: info.case_sensitive,
            show_hidden,
            sd,
        }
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
        let path = file_name.to_string_lossy();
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

    fn attributes(&self, id: NodeId, kind: FileKind, hidden: bool) -> u32 {
        let mut a = if kind == FileKind::Directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_READONLY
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
        FileInfo {
            file_attributes: self.attributes(meta.id, meta.kind, meta.hidden),
            reparse_tag: 0,
            allocation_size: size.div_ceil(CLUSTER) * CLUSTER,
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
        let meta = self.fs.metadata(id).map_err(|e| vfs_status(&e))?;
        let link = if meta.kind == FileKind::Symlink {
            Some(
                self.fs
                    .read_link(id)
                    .map_err(|e| vfs_status(&e))?
                    .into_bytes(),
            )
        } else {
            None
        };
        let info = self.file_info(&meta, link.as_ref().map(|l| l.len() as u64));
        Ok((meta, link, info))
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
        let entries = self.fs.read_dir(h.id).map_err(|e| vfs_status(&e))?;
        let mut di: DirInfo = DirInfo::new();
        if h.id != self.fs.root() {
            for dot in [".", ".."] {
                di.reset();
                *di.file_info_mut() = h.info.clone();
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
        let meta = self.fs.metadata(r.entry.id).map_err(|e| vfs_status(&e))?;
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
        _granted_access: u32,
        file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        let r = self.resolve(file_name)?;
        // SAFETY: `open` runs synchronously inside a WinFsp Create request,
        // so the operation context of this thread holds that request and
        // `Req.Create` is the active member of the request union (checked
        // through `Kind`).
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
        let (meta, link, info) = self.node_info(r.entry.id)?;
        let is_dir = meta.kind == FileKind::Directory;
        if create_options & FILE_DIRECTORY_FILE != 0 && !is_dir {
            return Err(status(STATUS_NOT_A_DIRECTORY));
        }
        if create_options & FILE_NON_DIRECTORY_FILE != 0 && is_dir {
            return Err(status(STATUS_FILE_IS_A_DIRECTORY));
        }
        if !self.case_sensitive {
            // Report the stored case so Windows shows the real name.
            let normalized: Vec<u16> = r.names.join("\\").encode_utf16().collect();
            if (normalized.len() + 1) * 2 < FSP_FSCTL_TRANSACT_RSP_BUFFER_SIZEMAX {
                file_info.set_normalized_name(&normalized, Some(u16::from(b'\\')));
            }
        }
        *file_info.as_mut() = info.clone();
        Ok(Handle {
            id: meta.id,
            kind: meta.kind,
            info,
            link,
            dir: DirBuffer::new(),
        })
    }

    fn close(&self, _context: Handle) {}

    fn get_file_info(&self, context: &Handle, file_info: &mut FileInfo) -> winfsp::Result<()> {
        *file_info = context.info.clone();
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
        let size = context.info.file_size;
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
                    let n = self
                        .fs
                        .read(context.id, offset + done as u64, &mut buffer[done..want])
                        .map_err(|e| vfs_status(&e))?;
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
        out_volume_info.total_size = self.total;
        out_volume_info.free_size = self.free;
        out_volume_info.set_volume_label(&self.label);
        Ok(())
    }

    // ----- everything that would change the volume -------------------------

    fn create(
        &self,
        _file_name: &U16CStr,
        _create_options: u32,
        _granted_access: u32,
        _file_attributes: u32,
        _security_descriptor: Option<&[c_void]>,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _extra_buffer_is_reparse_point: bool,
        _file_info: &mut OpenFileInfo,
    ) -> winfsp::Result<Handle> {
        write_protected()
    }

    fn overwrite(
        &self,
        _context: &Handle,
        _file_attributes: u32,
        _replace_file_attributes: bool,
        _allocation_size: u64,
        _extra_buffer: Option<&[u8]>,
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn write(
        &self,
        _context: &Handle,
        _buffer: &[u8],
        _offset: u64,
        _write_to_eof: bool,
        _constrained_io: bool,
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<u32> {
        write_protected()
    }

    fn set_basic_info(
        &self,
        _context: &Handle,
        _file_attributes: u32,
        _creation_time: u64,
        _last_access_time: u64,
        _last_write_time: u64,
        _last_change_time: u64,
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_delete(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _delete_file: bool,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_file_size(
        &self,
        _context: &Handle,
        _new_size: u64,
        _set_allocation_size: bool,
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn rename(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _new_file_name: &U16CStr,
        _replace_if_exists: bool,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_security(
        &self,
        _context: &Handle,
        _security_information: u32,
        _modification_descriptor: ModificationDescriptor,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_volume_label(
        &self,
        _volume_label: &U16CStr,
        _volume_info: &mut VolumeInfo,
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_reparse_point(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _buffer: &[u8],
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn delete_reparse_point(
        &self,
        _context: &Handle,
        _file_name: &U16CStr,
        _buffer: &[u8],
    ) -> winfsp::Result<()> {
        write_protected()
    }

    fn set_extended_attributes(
        &self,
        _context: &Handle,
        _buffer: &[u8],
        _file_info: &mut FileInfo,
    ) -> winfsp::Result<()> {
        write_protected()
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
}
