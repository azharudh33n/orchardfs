//! Shared contracts for Orchard.
//!
//! * [`BlockDevice`]: random-access, read-only byte source (disk, partition, image file).
//! * [`Filesystem`]: read-only view of one mounted volume (HFS+ or APFS).
//!
//! Filesystem crates implement [`Filesystem`] on top of a [`BlockDevice`].
//! The mount layer, CLI and service only talk to these traits.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

/// Errors returned by filesystem implementations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("not found")]
    NotFound,
    #[error("not a directory")]
    NotADirectory,
    #[error("is a directory")]
    IsADirectory,
    #[error("corrupt filesystem structure: {0}")]
    Corrupt(String),
    #[error("unsupported feature: {0}")]
    Unsupported(String),
    #[error("already exists")]
    AlreadyExists,
    #[error("directory not empty")]
    NotEmpty,
    #[error("no space left on the volume")]
    NoSpace,
    #[error("volume is read-only: {0}")]
    ReadOnly(String),
    #[error("invalid name: {0}")]
    InvalidName(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Random-access, read-only byte source.
///
/// Implementations must be safe to call from many threads at once.
pub trait BlockDevice: Send + Sync {
    /// Total size in bytes.
    fn size(&self) -> u64;

    /// Fill `buf` completely with bytes starting at `offset`.
    /// Returns an error (`UnexpectedEof`) if the range passes the end.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl<T: BlockDevice + ?Sized> BlockDevice for Arc<T> {
    fn size(&self) -> u64 {
        (**self).size()
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_exact_at(offset, buf)
    }
}

/// A block device that can also be written. Implementations must apply
/// writes in the order they are issued and make them durable on [`flush`].
///
/// [`flush`]: WritableBlockDevice::flush
pub trait WritableBlockDevice: BlockDevice {
    /// Write all of `buf` at `offset`. Fails (`UnexpectedEof`) past the end.
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()>;

    /// Make every earlier write durable (write barrier).
    fn flush(&self) -> io::Result<()>;
}

impl<T: WritableBlockDevice + ?Sized> WritableBlockDevice for Arc<T> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        (**self).write_all_at(offset, buf)
    }
    fn flush(&self) -> io::Result<()> {
        (**self).flush()
    }
}

/// A regular file (disk image) used as a block device.
pub struct FileDevice {
    file: File,
    size: u64,
}

impl FileDevice {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }

    /// Open an existing image file for reading and writing. The size never
    /// changes: writes past the end fail.
    pub fn open_rw(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }
}

impl WritableBlockDevice for FileDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.size)?;
        write_file_at(&self.file, offset, buf)
    }

    fn flush(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

impl BlockDevice for FileDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.size)?;
        read_file_at(&self.file, offset, buf)
    }
}

#[cfg(windows)]
fn read_file_at(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn write_file_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(unix)]
fn write_file_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(unix)]
fn read_file_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

/// A window `[offset, offset + len)` of another device, e.g. one partition.
pub struct SubDevice<D> {
    inner: D,
    offset: u64,
    len: u64,
}

impl<D: BlockDevice> SubDevice<D> {
    pub fn new(inner: D, offset: u64, len: u64) -> io::Result<Self> {
        match offset.checked_add(len) {
            Some(end) if end <= inner.size() => Ok(Self { inner, offset, len }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sub-device range outside parent device",
            )),
        }
    }
}

impl<D: BlockDevice> BlockDevice for SubDevice<D> {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.len)?;
        self.inner.read_exact_at(self.offset + offset, buf)
    }
}

impl<D: WritableBlockDevice> WritableBlockDevice for SubDevice<D> {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.len)?;
        self.inner.write_all_at(self.offset + offset, buf)
    }

    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn check_range(offset: u64, len: usize, size: u64) -> io::Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= size => Ok(()),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

/// Filesystem-specific node identifier (HFS+ catalog node ID, APFS object ID).
pub type NodeId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Directory,
    Symlink,
    /// FIFO, socket, device node. Shown but not readable.
    Other,
}

#[derive(Debug, Clone)]
pub struct Metadata {
    pub id: NodeId,
    pub kind: FileKind,
    /// Logical size in bytes (uncompressed size for compressed files).
    pub size: u64,
    /// Bytes allocated on disk.
    pub allocated_size: u64,
    pub created: Option<SystemTime>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub changed: Option<SystemTime>,
    /// POSIX mode bits (`0o7777` part only).
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub link_count: u32,
    /// Finder "hidden" flag or name starts with `.`.
    pub hidden: bool,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    /// Name as stored on disk, converted to a Rust string (NFD as on the Mac).
    pub name: String,
    pub id: NodeId,
    pub kind: FileKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsType {
    HfsPlus,
    Hfsx,
    Apfs,
}

#[derive(Debug, Clone)]
pub struct VolumeInfo {
    pub fs_type: FsType,
    pub label: String,
    pub uuid: Option<[u8; 16]>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub block_size: u32,
    pub case_sensitive: bool,
}

/// Read-only view of one volume. All paths are resolved by the caller with
/// [`Filesystem::lookup`], one component at a time.
pub trait Filesystem: Send + Sync {
    fn volume_info(&self) -> VolumeInfo;

    fn root(&self) -> NodeId;

    /// Find `name` inside directory `parent`. Matching follows the volume's
    /// rules (case-insensitive and normalization-insensitive unless the
    /// volume is case-sensitive). Returns `Ok(None)` when absent.
    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>>;

    /// All entries of a directory, without `.` and `..`.
    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>>;

    fn metadata(&self, node: NodeId) -> Result<Metadata>;

    /// Read file data at `offset`. Returns bytes read; 0 means end of file.
    /// Compressed files return decompressed bytes.
    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize>;

    fn read_link(&self, node: NodeId) -> Result<String>;

    fn list_xattrs(&self, node: NodeId) -> Result<Vec<String>>;

    fn get_xattr(&self, node: NodeId, name: &str) -> Result<Option<Vec<u8>>>;
}

/// Attributes to change with [`FilesystemMut::set_attributes`]. `None`
/// leaves a field unchanged.
#[derive(Debug, Clone, Default)]
pub struct SetAttributes {
    pub created: Option<SystemTime>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
    pub hidden: Option<bool>,
}

/// A volume mounted with write access.
///
/// Names are given as Windows sends them (any Unicode normalization); the
/// implementation converts them to the volume's on-disk form and enforces its
/// case and normalization rules. Changes become durable at [`sync`]; an
/// implementation may also commit earlier. After [`unmount`] every call fails
/// with [`Error::ReadOnly`].
///
/// [`sync`]: FilesystemMut::sync
/// [`unmount`]: FilesystemMut::unmount
pub trait FilesystemMut: Filesystem {
    /// Create an empty file. [`Error::AlreadyExists`] if the name is taken.
    fn create_file(&self, parent: NodeId, name: &str) -> Result<DirEntry>;

    /// Create an empty directory. [`Error::AlreadyExists`] if the name is taken.
    fn create_dir(&self, parent: NodeId, name: &str) -> Result<DirEntry>;

    /// Write `data` at `offset`, extending the file if needed (the gap reads
    /// as zeros). Returns bytes written. Compressed files are stored
    /// uncompressed after the first write.
    fn write(&self, node: NodeId, offset: u64, data: &[u8]) -> Result<usize>;

    /// Truncate or extend (with zeros) a file to `len` bytes.
    fn set_len(&self, node: NodeId, len: u64) -> Result<()>;

    /// Remove a file, symlink or empty directory ([`Error::NotEmpty`]).
    fn remove(&self, parent: NodeId, name: &str) -> Result<()>;

    /// Move/rename. With `replace`, an existing destination file is removed
    /// atomically; otherwise [`Error::AlreadyExists`]. A directory can't be
    /// moved into itself or its descendants.
    fn rename(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
        replace: bool,
    ) -> Result<()>;

    fn set_attributes(&self, node: NodeId, attrs: &SetAttributes) -> Result<()>;

    /// Make every earlier change durable and crash-consistent.
    fn sync(&self) -> Result<()>;

    /// Sync, then mark the volume cleanly unmounted. Further calls fail.
    fn unmount(&self) -> Result<()>;
}

/// Resolve a `/`-separated path from the root.
pub fn resolve_path(fs: &dyn Filesystem, path: &str) -> Result<DirEntry> {
    let mut current = DirEntry {
        name: String::new(),
        id: fs.root(),
        kind: FileKind::Directory,
    };
    for part in path.split(['/', '\\']).filter(|p| !p.is_empty()) {
        if current.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        current = fs.lookup(current.id, part)?.ok_or(Error::NotFound)?;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl BlockDevice for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            check_range(offset, buf.len(), self.size())?;
            let o = offset as usize;
            buf.copy_from_slice(&self.0[o..o + buf.len()]);
            Ok(())
        }
    }

    #[test]
    fn sub_device_reads_window() {
        let dev = SubDevice::new(Mem((0..100).collect()), 10, 20).unwrap();
        let mut b = [0u8; 3];
        dev.read_exact_at(17, &mut b).unwrap();
        assert_eq!(b, [27, 28, 29]);
        assert!(dev.read_exact_at(18, &mut b).is_err());
    }

    #[test]
    fn sub_device_rejects_bad_range() {
        assert!(SubDevice::new(Mem(vec![0; 10]), 5, 6).is_err());
    }
}
