//! Writable WinFsp mounts of an in-memory [`FilesystemMut`], driven through
//! `std::fs` and Win32 like Explorer, Notepad and Office do. Ignored by
//! default (they need WinFsp and create a drive letter). Run with:
//!
//! ```text
//! cargo test -p orchardfs-winmount --test writable -- --ignored --test-threads=1
//! ```

#![cfg(windows)]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{
    DirEntry, Error, FileKind, Filesystem, FilesystemMut, FsType, Metadata, NodeId, Result,
    SetAttributes, VolumeInfo,
};
use orchardfs_winmount::{mount_writable, MountHandle, MountOptions};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_FILE_EXISTS: i32 = 80;
const ERROR_INVALID_NAME: i32 = 123;
const ERROR_DIR_NOT_EMPTY: i32 = 145;
const ERROR_ALREADY_EXISTS: i32 = 183;

const TOTAL: u64 = 1 << 30;

// ----- in-memory writable file system -----------------------------------------

struct Node {
    name: String,
    parent: NodeId,
    kind: FileKind,
    data: Vec<u8>,
    hidden: bool,
    created: SystemTime,
    modified: SystemTime,
    accessed: SystemTime,
}

#[derive(Default)]
struct Inner {
    nodes: BTreeMap<NodeId, Node>,
    /// Folded name -> id, per directory.
    children: HashMap<NodeId, BTreeMap<String, NodeId>>,
    next: NodeId,
    syncs: u64,
    unmounted: bool,
}

/// Case-insensitive, normalization-insensitive like HFS+.
fn fold(s: &str) -> String {
    s.nfd().collect::<String>().to_lowercase()
}

/// In-memory [`FilesystemMut`] with HFS+-like name rules.
struct MemFs {
    inner: Mutex<Inner>,
}

const ROOT: NodeId = 2;

impl MemFs {
    fn new() -> Arc<Self> {
        let mut inner = Inner {
            next: 16,
            ..Inner::default()
        };
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        inner.nodes.insert(
            ROOT,
            Node {
                name: String::new(),
                parent: ROOT,
                kind: FileKind::Directory,
                data: vec![],
                hidden: false,
                created: t,
                modified: t,
                accessed: t,
            },
        );
        inner.children.insert(ROOT, BTreeMap::new());
        Arc::new(Self {
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    fn syncs(&self) -> u64 {
        self.lock().syncs
    }

    fn unmounted(&self) -> bool {
        self.lock().unmounted
    }

    /// Content of the file at a `/`-separated Mac path.
    fn data(&self, path: &str) -> Option<Vec<u8>> {
        let e = orchardfs_vfs::resolve_path(self, path).ok()?;
        Some(self.lock().nodes[&e.id].data.clone())
    }

    fn node_meta(&self, path: &str) -> Option<Metadata> {
        let e = orchardfs_vfs::resolve_path(self, path).ok()?;
        self.metadata(e.id).ok()
    }

    /// Names in a directory, sorted.
    fn names(&self, path: &str) -> Vec<String> {
        let e = orchardfs_vfs::resolve_path(self, path).unwrap();
        let mut n: Vec<String> = self
            .read_dir(e.id)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        n.sort();
        n
    }
}

impl Inner {
    fn live(&self) -> Result<()> {
        if self.unmounted {
            return Err(Error::ReadOnly("unmounted".into()));
        }
        Ok(())
    }

    fn node(&self, id: NodeId) -> Result<&Node> {
        self.nodes.get(&id).ok_or(Error::NotFound)
    }

    fn dir(&self, id: NodeId) -> Result<&BTreeMap<String, NodeId>> {
        if self.node(id)?.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        Ok(&self.children[&id])
    }

    fn entry(&self, id: NodeId) -> DirEntry {
        let n = &self.nodes[&id];
        DirEntry {
            name: n.name.clone(),
            id,
            kind: n.kind,
        }
    }

    fn file_mut(&mut self, id: NodeId) -> Result<&mut Node> {
        self.live()?;
        let n = self.nodes.get_mut(&id).ok_or(Error::NotFound)?;
        if n.kind == FileKind::Directory {
            return Err(Error::IsADirectory);
        }
        n.modified = SystemTime::now();
        Ok(n)
    }

    fn create(&mut self, parent: NodeId, name: &str, kind: FileKind) -> Result<DirEntry> {
        self.live()?;
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(Error::InvalidName(name.into()));
        }
        let key = fold(name);
        if self.dir(parent)?.contains_key(&key) {
            return Err(Error::AlreadyExists);
        }
        let id = self.next;
        self.next += 1;
        let now = SystemTime::now();
        self.nodes.insert(
            id,
            Node {
                // Stored decomposed, as HFS+ does.
                name: name.nfd().collect(),
                parent,
                kind,
                data: vec![],
                hidden: false,
                created: now,
                modified: now,
                accessed: now,
            },
        );
        if kind == FileKind::Directory {
            self.children.insert(id, BTreeMap::new());
        }
        self.children.get_mut(&parent).unwrap().insert(key, id);
        Ok(self.entry(id))
    }

    fn used(&self) -> u64 {
        self.nodes.values().map(|n| n.data.len() as u64).sum()
    }
}

impl Filesystem for MemFs {
    fn volume_info(&self) -> VolumeInfo {
        VolumeInfo {
            fs_type: FsType::HfsPlus,
            label: "WRITETEST".into(),
            uuid: Some([7; 16]),
            total_bytes: TOTAL,
            free_bytes: TOTAL - self.lock().used(),
            block_size: 4096,
            case_sensitive: false,
        }
    }

    fn root(&self) -> NodeId {
        ROOT
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        let fs = self.lock();
        let id = fs.dir(parent)?.get(&fold(name)).copied();
        Ok(id.map(|id| fs.entry(id)))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        let fs = self.lock();
        Ok(fs.dir(dir)?.values().map(|&id| fs.entry(id)).collect())
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let fs = self.lock();
        let n = fs.node(node)?;
        Ok(Metadata {
            id: node,
            kind: n.kind,
            size: n.data.len() as u64,
            allocated_size: n.data.len() as u64,
            created: Some(n.created),
            modified: Some(n.modified),
            accessed: Some(n.accessed),
            changed: None,
            mode: 0o644,
            uid: 501,
            gid: 20,
            link_count: 1,
            hidden: n.hidden || n.name.starts_with('.'),
        })
    }

    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let fs = self.lock();
        let n = fs.node(node)?;
        if n.kind == FileKind::Directory {
            return Err(Error::IsADirectory);
        }
        let start = (offset as usize).min(n.data.len());
        let len = buf.len().min(n.data.len() - start);
        buf[..len].copy_from_slice(&n.data[start..start + len]);
        Ok(len)
    }

    fn read_link(&self, node: NodeId) -> Result<String> {
        let fs = self.lock();
        let n = fs.node(node)?;
        if n.kind != FileKind::Symlink {
            return Err(Error::Unsupported("not a link".into()));
        }
        Ok(String::from_utf8_lossy(&n.data).into_owned())
    }

    fn list_xattrs(&self, _: NodeId) -> Result<Vec<String>> {
        Ok(vec![])
    }

    fn get_xattr(&self, _: NodeId, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

impl FilesystemMut for MemFs {
    fn create_file(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        self.lock().create(parent, name, FileKind::File)
    }

    fn create_dir(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        self.lock().create(parent, name, FileKind::Directory)
    }

    fn write(&self, node: NodeId, offset: u64, data: &[u8]) -> Result<usize> {
        let mut fs = self.lock();
        let n = fs.file_mut(node)?;
        let end = offset as usize + data.len();
        if n.data.len() < end {
            n.data.resize(end, 0);
        }
        n.data[offset as usize..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn set_len(&self, node: NodeId, len: u64) -> Result<()> {
        let mut fs = self.lock();
        fs.file_mut(node)?.data.resize(len as usize, 0);
        Ok(())
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut fs = self.lock();
        fs.live()?;
        let key = fold(name);
        let id = *fs.dir(parent)?.get(&key).ok_or(Error::NotFound)?;
        if fs.children.get(&id).is_some_and(|c| !c.is_empty()) {
            return Err(Error::NotEmpty);
        }
        fs.children.get_mut(&parent).unwrap().remove(&key);
        fs.children.remove(&id);
        fs.nodes.remove(&id);
        Ok(())
    }

    fn rename(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        let mut fs = self.lock();
        fs.live()?;
        let key = fold(name);
        let new_key = fold(new_name);
        let id = *fs.dir(parent)?.get(&key).ok_or(Error::NotFound)?;
        fs.dir(new_parent)?;
        // Not into itself or a descendant.
        let mut p = new_parent;
        loop {
            if p == id {
                return Err(Error::InvalidName("into itself".into()));
            }
            if p == ROOT {
                break;
            }
            p = fs.nodes[&p].parent;
        }
        if let Some(&other) = fs.children[&new_parent].get(&new_key) {
            if other != id {
                if !replace {
                    return Err(Error::AlreadyExists);
                }
                if fs.nodes[&other].kind == FileKind::Directory {
                    return Err(Error::IsADirectory);
                }
                fs.children.get_mut(&new_parent).unwrap().remove(&new_key);
                fs.nodes.remove(&other);
            }
        }
        fs.children.get_mut(&parent).unwrap().remove(&key);
        fs.children
            .get_mut(&new_parent)
            .unwrap()
            .insert(new_key, id);
        let n = fs.nodes.get_mut(&id).unwrap();
        n.parent = new_parent;
        n.name = new_name.nfd().collect();
        Ok(())
    }

    fn set_attributes(&self, node: NodeId, attrs: &SetAttributes) -> Result<()> {
        let mut fs = self.lock();
        fs.live()?;
        let n = fs.nodes.get_mut(&node).ok_or(Error::NotFound)?;
        if let Some(t) = attrs.created {
            n.created = t;
        }
        if let Some(t) = attrs.modified {
            n.modified = t;
        }
        if let Some(t) = attrs.accessed {
            n.accessed = t;
        }
        if let Some(h) = attrs.hidden {
            n.hidden = h;
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        let mut fs = self.lock();
        fs.live()?;
        fs.syncs += 1;
        Ok(())
    }

    fn unmount(&self) -> Result<()> {
        let mut fs = self.lock();
        fs.live()?;
        fs.syncs += 1;
        fs.unmounted = true;
        Ok(())
    }
}

// ----- helpers -----------------------------------------------------------------

fn mount(m: &Arc<MemFs>) -> (MountHandle, PathBuf) {
    let handle = mount_writable(m.clone(), MountOptions::default(), None).expect("mount");
    let root = PathBuf::from(format!("{}:\\", handle.letter()));
    eprintln!("mounted writable at {}", root.display());
    (handle, root)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 13) as u8)
        .collect()
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn os_error(r: io::Result<impl std::fmt::Debug>) -> Option<i32> {
    r.expect_err("expected an error").raw_os_error()
}

/// `GetVolumeInformationW` file system flags of a drive root.
fn volume_flags(root: &Path) -> u32 {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
    let mut flags = 0u32;
    // SAFETY: `flags` is a live out-parameter; other outputs are unused.
    unsafe {
        GetVolumeInformationW(
            &HSTRING::from(root.as_os_str()),
            None,
            None,
            None,
            Some(&mut flags),
            None,
        )
    }
    .expect("GetVolumeInformationW");
    flags
}

/// Free bytes of a drive as Windows reports them.
fn free_bytes(root: &Path) -> u64 {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut free = 0u64;
    // SAFETY: `free` is a live out-parameter.
    unsafe {
        GetDiskFreeSpaceExW(
            &HSTRING::from(root.as_os_str()),
            Some(&mut free),
            None,
            None,
        )
    }
    .expect("GetDiskFreeSpaceExW");
    free
}

fn set_attributes(path: &Path, attrs: u32) {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_FLAGS_AND_ATTRIBUTES};
    // SAFETY: the path is NUL-terminated and outlives the call.
    unsafe {
        SetFileAttributesW(
            &HSTRING::from(path.as_os_str()),
            FILE_FLAGS_AND_ATTRIBUTES(attrs),
        )
    }
    .expect("SetFileAttributesW");
}

// ----- tests -------------------------------------------------------------------

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn create_write_read_rename_delete() {
    let m = MemFs::new();
    let (handle, root) = mount(&m);
    assert!(handle.writable());
    let flags = volume_flags(&root);
    assert_eq!(flags & FILE_READ_ONLY_VOLUME, 0, "volume not read-only");
    assert_eq!(flags & FILE_NAMED_STREAMS, 0, "no named streams");

    // Create, write, read back; data and a sync reach the volume on close.
    let syncs = m.syncs();
    fs::write(root.join("hello.txt"), b"Hello, Mac!\n").unwrap();
    assert_eq!(m.data("hello.txt").unwrap(), b"Hello, Mac!\n");
    assert!(m.syncs() > syncs, "closing a written file syncs");
    assert_eq!(fs::read(root.join("HELLO.TXT")).unwrap(), b"Hello, Mac!\n");
    let meta = fs::metadata(root.join("hello.txt")).unwrap();
    assert_eq!(meta.len(), 12);
    assert!(!meta.permissions().readonly());
    assert_eq!(meta.file_attributes() & FILE_ATTRIBUTE_READONLY, 0);

    // Append (write to end of file), overwrite in place, extend, truncate.
    let mut f = OpenOptions::new()
        .append(true)
        .open(root.join("hello.txt"))
        .unwrap();
    f.write_all(b"more").unwrap();
    drop(f);
    assert_eq!(m.data("hello.txt").unwrap(), b"Hello, Mac!\nmore");
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("hello.txt"))
        .unwrap();
    f.seek(SeekFrom::Start(7)).unwrap();
    f.write_all(b"PC").unwrap();
    f.seek(SeekFrom::Start(20)).unwrap();
    f.write_all(b"end").unwrap();
    f.flush().unwrap();
    f.sync_all().unwrap();
    let mut back = String::new();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_string(&mut back).unwrap();
    assert_eq!(back, "Hello, PCc!\nmore\0\0\0\0end");
    f.set_len(5).unwrap();
    drop(f);
    assert_eq!(m.data("hello.txt").unwrap(), b"Hello");
    // Truncate on open (overwrite).
    File::create(root.join("hello.txt"))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    assert_eq!(m.data("hello.txt").unwrap(), b"x");

    // create_new on an existing name.
    let err = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("Hello.txt"));
    assert_eq!(os_error(err), Some(ERROR_FILE_EXISTS));

    // Times and the hidden attribute.
    let t = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let f = OpenOptions::new()
        .write(true)
        .open(root.join("hello.txt"))
        .unwrap();
    f.set_modified(t).unwrap();
    drop(f);
    assert_eq!(m.node_meta("hello.txt").unwrap().modified, Some(t));
    assert_eq!(
        fs::metadata(root.join("hello.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        t
    );
    set_attributes(&root.join("hello.txt"), FILE_ATTRIBUTE_HIDDEN);
    assert!(m.node_meta("hello.txt").unwrap().hidden);
    let a = fs::metadata(root.join("hello.txt"))
        .unwrap()
        .file_attributes();
    assert_ne!(a & FILE_ATTRIBUTE_HIDDEN, 0);
    set_attributes(&root.join("hello.txt"), 0x80); // FILE_ATTRIBUTE_NORMAL
    assert!(!m.node_meta("hello.txt").unwrap().hidden);

    // Folders, moves and renames.
    fs::create_dir(root.join("Docs")).unwrap();
    fs::create_dir_all(root.join("Docs").join("a").join("b")).unwrap();
    assert_eq!(
        os_error(fs::create_dir(root.join("docs"))),
        Some(ERROR_ALREADY_EXISTS)
    );
    fs::rename(root.join("hello.txt"), root.join("Docs").join("moved.txt")).unwrap();
    assert_eq!(m.data("Docs/moved.txt").unwrap(), b"x");
    assert!(m.data("hello.txt").is_none());
    fs::rename(
        root.join("Docs").join("moved.txt"),
        root.join("Docs").join("MOVED.txt"),
    )
    .unwrap();
    assert_eq!(m.names("Docs"), ["MOVED.txt", "a"], "case-only rename");
    fs::rename(root.join("Docs").join("a"), root.join("A2")).unwrap();
    assert!(fs::metadata(root.join("A2").join("b")).unwrap().is_dir());
    // A folder can't move into itself.
    assert!(fs::rename(root.join("A2"), root.join("A2").join("b").join("c")).is_err());

    // Rename onto an existing file: replaced (MoveFileEx REPLACE_EXISTING).
    fs::write(root.join("Docs").join("other.txt"), b"other").unwrap();
    fs::rename(
        root.join("Docs").join("other.txt"),
        root.join("Docs").join("moved.txt"),
    )
    .unwrap();
    assert_eq!(m.data("Docs/MOVED.txt").unwrap(), b"other");
    // ...but never onto a folder.
    fs::write(root.join("f.txt"), b"f").unwrap();
    assert_eq!(
        os_error(fs::rename(root.join("f.txt"), root.join("A2"))),
        Some(ERROR_ACCESS_DENIED)
    );

    // Deleting: a non-empty folder refuses; files and empty folders go.
    assert_eq!(
        os_error(fs::remove_dir(root.join("A2"))),
        Some(ERROR_DIR_NOT_EMPTY)
    );
    assert!(m.node_meta("A2/b").is_some());
    fs::remove_dir(root.join("A2").join("b")).unwrap();
    fs::remove_dir(root.join("A2")).unwrap();
    fs::remove_file(root.join("f.txt")).unwrap();
    fs::remove_dir_all(root.join("Docs")).unwrap();
    assert!(m.names("").is_empty(), "{:?}", m.names(""));

    // Delete on close.
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(root.join("temp.bin"))
        .unwrap();
    f.write_all(b"scratch").unwrap();
    assert!(m.data("temp.bin").is_some());
    drop(f);
    assert!(m.data("temp.bin").is_none());

    // Names: mapped characters go back to the Mac form; streams refused.
    fs::write(root.join("a\u{F03A}b?.txt".replace('?', "\u{F03F}")), b"c").unwrap();
    assert_eq!(m.names(""), ["a:b?.txt"]);
    fs::write(root.join("caf\u{e9}.txt"), b"nfc").unwrap();
    assert_eq!(fs::read(root.join("cafe\u{301}.txt")).unwrap(), b"nfc");
    assert_eq!(
        os_error(File::create(root.join("caf\u{e9}.txt:stream"))),
        Some(ERROR_INVALID_NAME)
    );
    assert_eq!(
        os_error(File::create(root.join("bad\u{F02F}slash"))),
        Some(ERROR_INVALID_NAME)
    );

    // Free space follows the data.
    let before = free_bytes(&root);
    fs::write(root.join("big.bin"), vec![1u8; 4 << 20]).unwrap();
    std::thread::sleep(Duration::from_millis(1100)); // volume info timeout
    assert!(
        free_bytes(&root) <= before - (4 << 20),
        "free space updated"
    );

    // Clean unmount: the volume is closed exactly once, after the mount.
    handle.close().expect("clean unmount");
    assert!(m.unmounted());
    assert!(fs::metadata(&root).is_err(), "drive gone");
}

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn notepad_and_office_save_patterns() {
    let m = MemFs::new();
    let (handle, root) = mount(&m);

    // Notepad-like: write the new text to a temporary file, then rename it
    // over the original.
    fs::write(root.join("notes.txt"), b"version 1").unwrap();
    let tmp = root.join("notes.txt.tmp");
    fs::write(&tmp, b"version 2, longer").unwrap();
    let syncs = m.syncs();
    fs::rename(&tmp, root.join("notes.txt")).unwrap();
    assert!(m.syncs() > syncs, "a rename is made durable at once");
    assert_eq!(m.data("notes.txt").unwrap(), b"version 2, longer");
    assert_eq!(m.names(""), ["notes.txt"]);

    // ReplaceFileW (used by many editors): keeps a backup of the original.
    fs::write(root.join("notes.new"), b"version 3").unwrap();
    {
        use windows::core::HSTRING;
        use windows::Win32::Storage::FileSystem::{ReplaceFileW, REPLACE_FILE_FLAGS};
        // SAFETY: the paths are NUL-terminated and outlive the call.
        unsafe {
            ReplaceFileW(
                &HSTRING::from(root.join("notes.txt").as_os_str()),
                &HSTRING::from(root.join("notes.new").as_os_str()),
                &HSTRING::from(root.join("notes.bak").as_os_str()),
                REPLACE_FILE_FLAGS(0),
                None,
                None,
            )
        }
        .expect("ReplaceFileW");
    }
    assert_eq!(m.data("notes.txt").unwrap(), b"version 3");
    assert_eq!(m.data("notes.bak").unwrap(), b"version 2, longer");
    assert_eq!(m.names(""), ["notes.bak", "notes.txt"]);
    fs::remove_file(root.join("notes.bak")).unwrap();

    // Office-like (Word): owner lock file, temporary file with the new
    // document, original renamed to a backup, temporary renamed to the
    // original, backup deleted, lock file deleted on close.
    fs::write(root.join("Report.docx"), pattern(30_000, 1)).unwrap();
    let lock = root.join("~$Report.docx");
    let mut owner = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .unwrap();
    owner.write_all(&[0x0b; 162]).unwrap();
    owner.flush().unwrap();
    set_attributes(&lock, FILE_ATTRIBUTE_HIDDEN);
    assert!(m.node_meta("~$Report.docx").unwrap().hidden);

    let wrl1 = root.join("~WRL0001.tmp");
    let mut t = File::create(&wrl1).unwrap();
    t.write_all(&pattern(45_000, 2)).unwrap();
    t.sync_all().unwrap();
    drop(t);
    fs::rename(root.join("Report.docx"), root.join("~WRL0002.tmp")).unwrap();
    fs::rename(&wrl1, root.join("Report.docx")).unwrap();
    fs::remove_file(root.join("~WRL0002.tmp")).unwrap();
    drop(owner);
    fs::remove_file(&lock).unwrap();

    assert_eq!(m.names(""), ["Report.docx", "notes.txt"]);
    assert_eq!(
        sha256(&m.data("Report.docx").unwrap()),
        sha256(&pattern(45_000, 2))
    );
    assert_eq!(
        sha256(&fs::read(root.join("report.DOCX")).unwrap()),
        sha256(&pattern(45_000, 2))
    );

    handle.close().expect("clean unmount");
    assert!(m.unmounted());
}

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn copy_in_50_mb_and_a_folder_of_1000_files() {
    let m = MemFs::new();
    let (handle, root) = mount(&m);

    // Copy a 50 MB file in, as Explorer does (CopyFileEx).
    let src = std::env::temp_dir().join(format!("orchard-writable-src-{}", std::process::id()));
    let data = pattern(50 << 20, 3);
    fs::write(&src, &data).unwrap();
    let start = Instant::now();
    fs::copy(&src, root.join("big.bin")).unwrap();
    let took = start.elapsed();
    fs::remove_file(&src).unwrap();
    eprintln!(
        "copied 50 MB in {took:?} ({:.0} MB/s)",
        50.0 / took.as_secs_f64()
    );
    assert_eq!(sha256(&m.data("big.bin").unwrap()), sha256(&data));
    assert_eq!(
        sha256(&fs::read(root.join("big.bin")).unwrap()),
        sha256(&data)
    );

    // A folder with 1,000 entries.
    fs::create_dir(root.join("many")).unwrap();
    let start = Instant::now();
    for i in 0..1000 {
        fs::write(
            root.join("many").join(format!("file_{i:04}.txt")),
            format!("{i}"),
        )
        .unwrap();
    }
    eprintln!("created 1000 files in {:?}", start.elapsed());
    let listed: Vec<String> = fs::read_dir(root.join("many"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(listed.len(), 1000);
    assert_eq!(m.names("many").len(), 1000);
    assert_eq!(
        fs::read_to_string(root.join("many").join("file_0777.txt")).unwrap(),
        "777"
    );
    fs::remove_dir_all(root.join("many")).unwrap();
    assert_eq!(m.names(""), ["big.bin"]);

    handle.close().expect("clean unmount");
    assert!(m.unmounted());
}

#[test]
#[ignore = "needs WinFsp; mounts a drive letter"]
fn dropping_the_handle_unmounts_cleanly_and_symlinks_stay_read_only() {
    let m = MemFs::new();
    {
        let mut fs = m.lock();
        let link = fs.create(ROOT, "link", FileKind::Symlink).unwrap();
        fs.nodes.get_mut(&link.id).unwrap().data = b"target".to_vec();
    }
    let (handle, root) = mount(&m);
    assert_eq!(fs::read(root.join("link")).unwrap(), b"target");
    let err = OpenOptions::new().write(true).open(root.join("link"));
    assert_eq!(os_error(err), Some(ERROR_ACCESS_DENIED));
    // A symlink can still be renamed and deleted.
    fs::rename(root.join("link"), root.join("link2")).unwrap();
    fs::remove_file(root.join("link2")).unwrap();
    handle.sync().unwrap();

    fs::write(root.join("last.txt"), b"bye").unwrap();
    drop(handle);
    assert!(m.unmounted(), "drop closes the volume");
    assert_eq!(m.data("last.txt").unwrap(), b"bye");
}

// ----- the real HFS+ writer --------------------------------------------------------

/// A copy of a fixture image, deleted when dropped.
struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn fixture_copy(name: &str) -> TempImage {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(format!("{name}.img.gz"));
    let dst = std::env::temp_dir().join(format!(
        "orchard-winmount-rw-{name}-{}.img",
        std::process::id()
    ));
    let guard = TempImage(dst.clone());
    let mut dec = flate2::read::MultiGzDecoder::new(File::open(src).unwrap());
    io::copy(&mut dec, &mut File::create(&dst).unwrap()).unwrap();
    guard
}

/// The `/`-separated Mac path's file content, read through a fresh
/// read-only open of the image.
fn read_back(vol: &Arc<dyn Filesystem>, path: &str) -> Option<Vec<u8>> {
    let e = orchardfs_vfs::resolve_path(&**vol, path).ok()?;
    let mut out = vec![0u8; vol.metadata(e.id).ok()?.size as usize];
    let mut done = 0;
    while done < out.len() {
        let n = vol.read(e.id, done as u64, &mut out[done..]).ok()?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Some(out)
}

#[test]
#[ignore = "needs WinFsp and tests/fixtures; mounts a drive letter"]
fn real_hfsplus_image_written_through_windows_reads_back() {
    let img = fixture_copy("hfsplus-journaled");
    let dev = orchardfs_engine::open_image_rw(&img.0).unwrap();
    let rw = orchardfs_engine::open_volume_writable(dev, "p1").expect("open writable");
    let handle = mount_writable(rw, MountOptions::default(), None).expect("mount");
    let root = PathBuf::from(format!("{}:\\", handle.letter()));
    eprintln!("journaled fixture mounted writable at {}", root.display());

    // Existing content is readable and editable.
    assert_eq!(
        fs::read(root.join("hello.txt")).unwrap().len() as u64,
        fs::metadata(root.join("hello.txt")).unwrap().len()
    );
    fs::write(root.join("hello.txt"), b"edited on Windows\n").unwrap();
    // New files and folders, a Notepad-like save, a rename, a delete.
    fs::create_dir(root.join("From Windows")).unwrap();
    let big = pattern(3 << 20, 9);
    fs::write(root.join("From Windows").join("big.bin"), &big).unwrap();
    fs::write(
        root.join("From Windows")
            .join("caf\u{e9} \u{F03A} note.txt"),
        b"nfc",
    )
    .unwrap();
    fs::write(root.join("notes.txt"), b"v1").unwrap();
    fs::write(root.join("notes.tmp"), b"v2").unwrap();
    fs::rename(root.join("notes.tmp"), root.join("notes.txt")).unwrap();
    fs::rename(
        root.join("empty.txt"),
        root.join("From Windows").join("moved.txt"),
    )
    .unwrap();
    fs::remove_file(root.join("name with spaces & (parens).txt")).unwrap();
    assert_eq!(
        os_error(fs::remove_dir(root.join("deep"))),
        Some(ERROR_DIR_NOT_EMPTY)
    );
    // Office-like save.
    fs::write(root.join("Report.docx"), pattern(30_000, 1)).unwrap();
    let lock = root.join("~$Report.docx");
    let mut owner = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .unwrap();
    owner.write_all(&[0x0b; 162]).unwrap();
    set_attributes(&lock, FILE_ATTRIBUTE_HIDDEN);
    fs::write(root.join("~WRL0001.tmp"), pattern(45_000, 2)).unwrap();
    fs::rename(root.join("Report.docx"), root.join("~WRL0002.tmp")).unwrap();
    fs::rename(root.join("~WRL0001.tmp"), root.join("Report.docx")).unwrap();
    fs::remove_file(root.join("~WRL0002.tmp")).unwrap();
    drop(owner);
    fs::remove_file(&lock).unwrap();
    // A folder of 300 files (catalog node splits).
    fs::create_dir(root.join("From Windows").join("many")).unwrap();
    for i in 0..300 {
        let p = root
            .join("From Windows")
            .join("many")
            .join(format!("file_{i:04}_with_a_longer_name.txt"));
        fs::write(p, format!("{i}")).unwrap();
    }
    assert_eq!(
        fs::read_dir(root.join("From Windows").join("many"))
            .unwrap()
            .count(),
        300
    );
    handle.close().expect("clean unmount");

    // The writer's offline consistency check (a subset of fsck_hfs).
    let disk = orchardfs_engine::open_image(&img.0).unwrap();
    let part = orchardfs_partition::scan(&*disk).unwrap()[0].clone();
    let sub = orchardfs_vfs::SubDevice::new(disk.clone(), part.offset, part.len).unwrap();
    let problems = orchardfs_hfsplus::check_volume(Arc::new(sub));
    assert!(problems.is_empty(), "{problems:#?}");

    // Re-open read-only from scratch and check every change.
    let vols = orchardfs_engine::open_volumes(disk).unwrap();
    let vol = vols
        .into_iter()
        .find_map(|v| v.fs)
        .expect("volume opens read-only after writing");
    assert_eq!(
        read_back(&vol, "hello.txt").unwrap(),
        b"edited on Windows\n"
    );
    assert_eq!(
        sha256(&read_back(&vol, "From Windows/big.bin").unwrap()),
        sha256(&big)
    );
    assert_eq!(
        read_back(&vol, "From Windows/caf\u{e9} : note.txt").unwrap(),
        b"nfc"
    );
    assert_eq!(read_back(&vol, "notes.txt").unwrap(), b"v2");
    assert!(read_back(&vol, "notes.tmp").is_none());
    assert_eq!(read_back(&vol, "From Windows/moved.txt").unwrap(), b"");
    assert!(read_back(&vol, "empty.txt").is_none());
    assert!(read_back(&vol, "name with spaces & (parens).txt").is_none());
    assert!(read_back(&vol, "deep/a/b/c/d/e/f/g/h/leaf.txt").is_some());
    assert_eq!(
        sha256(&read_back(&vol, "Report.docx").unwrap()),
        sha256(&pattern(45_000, 2))
    );
    for gone in ["~$Report.docx", "~WRL0001.tmp", "~WRL0002.tmp"] {
        assert!(read_back(&vol, gone).is_none(), "{gone}");
    }
    assert_eq!(
        read_back(&vol, "From Windows/many/file_0299_with_a_longer_name.txt").unwrap(),
        b"299"
    );
}
