//! Read-only HFS+ / HFSX reader (clean-room, from Apple TN1150).
//!
//! [`HfsPlus::open`] takes a [`BlockDevice`] that starts at the volume (the
//! volume header is at byte 1024) and implements [`Filesystem`].
//!
//! Covered: primary and alternate volume header, catalog / extents overflow /
//! attributes B-trees, forks with overflow extents, TN1150 Unicode name
//! comparison (HFSX binary compare), file and directory hard links,
//! symbolic links, extended attributes (inline and fork), resource fork and
//! Finder info as attributes, decmpfs compression (zlib, LZVN, LZFSE), and
//! in-memory journal replay. [`HfsPlus`] never writes the device.
//!
//! Opt-in write support lives in the `write` module: [`HfsPlusMut`]
//! (see [`HfsPlus::open_writable`], [`write_refusal`], [`check_volume`]).
//!
//! Node IDs are catalog node IDs (CNIDs). A hard link reports the CNID of
//! the file or directory it points to, as `stat` does on macOS, so all
//! links to one file share an ID.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orchardfs_decmpfs::{ChunkCache, Decmpfs, ReadAt};
use orchardfs_vfs::{
    BlockDevice, DirEntry, Error, FileKind, Filesystem, FsType, Metadata, NodeId, Result,
    VolumeInfo,
};

mod attributes;
mod btree;
mod bytes;
mod catalog;
mod fork;
mod journal;
mod lru;
mod unicode;
mod volume;
pub mod walk;
mod write;

#[cfg(test)]
mod testimg;
#[cfg(test)]
mod tests;

use btree::BTree;
use bytes::{be_u32, corrupt, u8_at};
use catalog::{Entry, Record, ROOT_FOLDER_ID};
use fork::{Fork, DATA_FORK, RESOURCE_FORK};
use lru::Lru;
use volume::{Extent, ForkData, VolumeHeader};

pub use walk::walk;
pub use write::{check_volume, write_refusal, HfsPlusMut};

/// Folder holding the indirect nodes of file hard links.
const PRIVATE_FILES_DIR: &str = "\0\0\0\0HFS+ Private Data";
/// Folder holding the targets of directory hard links.
const PRIVATE_DIRS_DIR: &str = ".HFS+ Private Directory Data\r";
const JOURNAL_FILES: [&str; 2] = [".journal", ".journal_info_block"];

const XATTR_RESOURCE_FORK: &str = "com.apple.ResourceFork";
const XATTR_FINDER_INFO: &str = "com.apple.FinderInfo";
const CATALOG_FILE_ID: u32 = 4;
const ATTRIBUTES_FILE_ID: u32 = 8;
const KEY_COMPARE_BINARY: u8 = 0xBC;

/// Seconds from 1904-01-01 to 1970-01-01.
const HFS_EPOCH_OFFSET: i64 = 2_082_844_800;
const MAX_XATTR_SIZE: u64 = 128 << 20;
const MAX_LINK_SIZE: u64 = 1 << 20;
const NODE_CACHE: usize = 1024;

const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const S_IFDIR: u16 = 0o040000;
/// macOS "unknown" user and group, used when a record has no BSD info.
const UNKNOWN_ID: u32 = 99;

/// What a file's data is.
enum Content {
    Plain,
    Compressed(Arc<Decmpfs>),
    /// `UF_COMPRESSED` file whose decmpfs data cannot be used.
    Broken {
        size: u64,
        unsupported: bool,
        msg: String,
    },
}

/// A catalog entry with hard links resolved and forks mapped.
struct Node {
    /// Effective CNID (the target for hard links).
    id: u32,
    name: Vec<u16>,
    entry: Entry,
    kind: FileKind,
    link_count: u32,
    data: Fork,
    rsrc: Fork,
    content: Content,
}

impl Node {
    fn compressed_flag(&self) -> bool {
        !self.entry.is_folder
            && u32::from(self.entry.bsd.owner_flags) & orchardfs_decmpfs::UF_COMPRESSED != 0
    }

    fn size(&self) -> u64 {
        match &self.content {
            Content::Compressed(d) => d.uncompressed_size(),
            Content::Broken { size, .. } => *size,
            Content::Plain => self.data.logical_size,
        }
    }
}

/// Resource fork of a file as a decmpfs byte source.
struct ForkSource<'a> {
    fork: &'a Fork,
    dev: &'a dyn BlockDevice,
}

impl ReadAt for ForkSource<'_> {
    fn len(&self) -> u64 {
        self.fork.logical_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.fork.read_exact_at(self.dev, offset, buf)
    }
}

/// An open HFS+ or HFSX volume.
pub struct HfsPlus {
    dev: Arc<dyn BlockDevice>,
    vh: VolumeHeader,
    case_sensitive: bool,
    label: String,
    extents: BTree,
    catalog: BTree,
    attributes: Option<BTree>,
    private_files_dir: Option<u32>,
    private_dirs_dir: Option<u32>,
    /// Root entries never shown (metadata folders, journal files).
    hidden_root: Vec<u32>,
    warnings: Vec<String>,
    nodes: Mutex<Lru<u32, Arc<Node>>>,
    /// Decoded decmpfs chunks by (CNID, chunk index), inline payloads
    /// included, bounded by total size.
    chunks: ChunkCache,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn find_overflow(
    tree: &BTree,
    file_id: u32,
    fork_type: u8,
    start: u32,
) -> Result<Option<[Extent; 8]>> {
    // Extents key: forkType u8, pad u8, fileID u32, startBlock u32.
    let mut cmp = |key: &[u8]| -> Result<Ordering> {
        let k = (be_u32(key, 2)?, u8_at(key, 0)?, be_u32(key, 6)?);
        Ok(k.cmp(&(file_id, fork_type, start)))
    };
    tree.find(&mut cmp)?
        .map(|(_, data)| volume::parse_extents(&data))
        .transpose()
}

impl HfsPlus {
    /// Open the volume on `dev` (volume header at byte 1024).
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let mut warnings = Vec::new();
        let raw_vh = volume::read_volume_header(&*dev, &mut warnings)?;
        let (dev, vh) = match journal::replay(&dev, &raw_vh, &mut warnings) {
            Some(overlay) => {
                let replayed: Arc<dyn BlockDevice> = Arc::new(overlay);
                // The journal usually rewrites the volume header too.
                match volume::read_at(&*replayed, 1024) {
                    Ok(vh) => (replayed, vh),
                    Err(e) => {
                        warnings.push(format!(
                            "volume header invalid after journal replay ({e}); using it from before replay"
                        ));
                        (replayed, raw_vh)
                    }
                }
            }
            None => (dev, raw_vh),
        };
        Self::from_header(dev, vh, warnings)
    }

    /// Open the volume on `dev` with an already chosen volume header (no
    /// journal replay).
    fn from_header(
        dev: Arc<dyn BlockDevice>,
        vh: VolumeHeader,
        mut warnings: Vec<String>,
    ) -> Result<Self> {
        let (extents, catalog, attributes) = Self::open_trees(&dev, &vh, &mut warnings)?;
        let case_sensitive = vh.is_hfsx() && catalog.key_compare_type == KEY_COMPARE_BINARY;
        let mut fs = Self {
            dev,
            vh,
            case_sensitive,
            label: String::new(),
            extents,
            catalog,
            attributes,
            private_files_dir: None,
            private_dirs_dir: None,
            hidden_root: Vec::new(),
            warnings,
            nodes: Mutex::new(Lru::new(NODE_CACHE)),
            chunks: ChunkCache::default(),
        };
        let (_, root_name) = fs
            .thread(ROOT_FOLDER_ID)?
            .ok_or_else(|| corrupt("root folder thread record missing"))?;
        fs.label = unicode::from_catalog_name(&root_name);
        fs.private_files_dir = fs.child_id(ROOT_FOLDER_ID, PRIVATE_FILES_DIR)?;
        fs.private_dirs_dir = fs.child_id(ROOT_FOLDER_ID, PRIVATE_DIRS_DIR)?;
        fs.hidden_root.extend(fs.private_files_dir);
        fs.hidden_root.extend(fs.private_dirs_dir);
        if fs.vh.journaled() {
            // TN1150: a journaling implementation must keep these from being
            // used as normal files.
            for name in JOURNAL_FILES {
                let id = fs.child_id(ROOT_FOLDER_ID, name)?;
                fs.hidden_root.extend(id);
            }
        }
        Ok(fs)
    }

    /// Re-read the B-tree headers after the writer changed the volume, and
    /// drop every cached node. Private folders and journal files never move.
    pub(crate) fn reload(&mut self, vh: VolumeHeader) -> Result<()> {
        let mut warnings = Vec::new();
        let (extents, catalog, attributes) = Self::open_trees(&self.dev, &vh, &mut warnings)?;
        if let Some(w) = warnings.into_iter().next() {
            return Err(corrupt(w));
        }
        self.vh = vh;
        self.extents = extents;
        self.catalog = catalog;
        self.attributes = attributes;
        self.nodes = Mutex::new(Lru::new(NODE_CACHE));
        self.chunks = ChunkCache::default();
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn open_trees(
        dev: &Arc<dyn BlockDevice>,
        vh: &VolumeHeader,
        warnings: &mut Vec<String>,
    ) -> Result<(BTree, BTree, Option<BTree>)> {
        let bs = vh.block_size;
        let extents = BTree::open("extents", dev.clone(), Fork::inline(&vh.extents_file, bs))?;
        let catalog_fork = Fork::build(&vh.catalog_file, bs, |start| {
            find_overflow(&extents, CATALOG_FILE_ID, DATA_FORK, start)
        })?;
        let catalog = BTree::open("catalog", dev.clone(), catalog_fork)?;
        let attributes = if vh.attributes_file.extents[0].count == 0 {
            None
        } else {
            let opened = Fork::build(&vh.attributes_file, bs, |start| {
                find_overflow(&extents, ATTRIBUTES_FILE_ID, DATA_FORK, start)
            })
            .and_then(|f| BTree::open("attributes", dev.clone(), f));
            match opened {
                Ok(t) => Some(t),
                Err(e) => {
                    warnings.push(format!(
                        "attributes file unusable, extended attributes hidden: {e}"
                    ));
                    None
                }
            }
        };
        Ok((extents, catalog, attributes))
    }

    /// Problems found while opening (bad primary header, journal not
    /// replayed or replayed, unusable attributes file). Empty when clean.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// 64-bit volume identifier from the volume header's Finder info.
    pub fn volume_id(&self) -> u64 {
        self.vh.volume_id()
    }

    /// True when a dirty journal was replayed into memory.
    pub fn journal_replayed(&self) -> bool {
        self.warnings
            .iter()
            .any(|w| w.starts_with("journal replayed"))
    }

    // ----- catalog access -------------------------------------------------

    /// Leaf record with key `(parent, name)`, with the stored name.
    fn catalog_find(&self, parent: u32, name: &[u16]) -> Result<Option<(Vec<u16>, Record)>> {
        let cs = self.case_sensitive;
        let mut cmp = |key: &[u8]| catalog::compare_key(key, parent, name, cs);
        let Some((key, data)) = self.catalog.find(&mut cmp)? else {
            return Ok(None);
        };
        let (_, stored) = catalog::parse_key(&key)?;
        let stored = bytes::utf16_units(stored).collect();
        Ok(Some((stored, catalog::parse_record(&data)?)))
    }

    /// `(parentID, name)` from the thread record of `id`.
    fn thread(&self, id: u32) -> Result<Option<(u32, Vec<u16>)>> {
        match self.catalog_find(id, &[])? {
            Some((_, Record::Thread { parent, name })) => Ok(Some((parent, name))),
            _ => Ok(None),
        }
    }

    fn child_id(&self, parent: u32, name: &str) -> Result<Option<u32>> {
        let units: Vec<u16> = name.encode_utf16().collect();
        Ok(match self.catalog_find(parent, &units)? {
            Some((_, Record::Entry(e))) => Some(e.id),
            _ => None,
        })
    }

    /// Name and record of catalog node `id`, found through its thread.
    fn entry_by_id(&self, id: u32) -> Result<Option<(u32, Vec<u16>, Entry)>> {
        let Some((parent, name)) = self.thread(id)? else {
            return Ok(None);
        };
        match self.catalog_find(parent, &name)? {
            Some((stored, Record::Entry(e))) if e.id == id => Ok(Some((parent, stored, *e))),
            _ => Err(corrupt(format!(
                "thread of node {id} points to a missing record"
            ))),
        }
    }

    /// Target of a file or directory hard link. `None` for other entries and
    /// for broken links (which are then shown as the link file itself).
    fn link_target(&self, e: &Entry) -> Result<Option<(Vec<u16>, Entry)>> {
        let (dir, prefix) = if e.is_file_hard_link() {
            (self.private_files_dir, "iNode")
        } else if e.is_dir_hard_link() {
            (self.private_dirs_dir, "dir_")
        } else {
            return Ok(None);
        };
        let Some(dir) = dir else {
            return Ok(None);
        };
        let name: Vec<u16> = format!("{prefix}{}", e.bsd.special)
            .encode_utf16()
            .collect();
        Ok(match self.catalog_find(dir, &name)? {
            Some((stored, Record::Entry(t))) if t.is_folder == e.is_dir_hard_link() => {
                Some((stored, *t))
            }
            _ => None,
        })
    }

    fn is_hidden(&self, parent: u32, id: u32) -> bool {
        parent == ROOT_FOLDER_ID && self.hidden_root.contains(&id)
    }

    fn dir_entry(&self, name: &[u16], e: &Entry) -> Result<DirEntry> {
        let (id, kind) = match self.link_target(e)? {
            Some((_, t)) => (t.id, kind_of(&t)),
            None => (e.id, kind_of(e)),
        };
        Ok(DirEntry {
            name: unicode::from_catalog_name(name),
            id: NodeId::from(id),
            kind,
        })
    }

    // ----- nodes ----------------------------------------------------------

    fn node(&self, id: NodeId) -> Result<Arc<Node>> {
        let id = u32::try_from(id).map_err(|_| Error::NotFound)?;
        if let Some(n) = lock(&self.nodes).get(&id) {
            return Ok(n);
        }
        let (parent, name, entry) = self.entry_by_id(id)?.ok_or(Error::NotFound)?;
        let node = Arc::new(self.build_node(parent, name, entry)?);
        lock(&self.nodes).put(id, node.clone());
        Ok(node)
    }

    fn build_node(&self, parent: u32, name: Vec<u16>, entry: Entry) -> Result<Node> {
        let (name, entry, indirect) = match self.link_target(&entry)? {
            Some((n, t)) => (n, t, true),
            None => {
                let indirect = Some(parent) == self.private_files_dir;
                (name, entry, indirect)
            }
        };
        let kind = kind_of(&entry);
        let link_count = if entry.is_folder {
            2
        } else if indirect {
            // Indirect node of a file hard link: `special` is its link count.
            entry.bsd.special.max(1)
        } else {
            1
        };
        let (data, rsrc) = if entry.is_folder {
            (Fork::default(), Fork::default())
        } else {
            (
                self.file_fork(entry.id, DATA_FORK, &entry.data)?,
                self.file_fork(entry.id, RESOURCE_FORK, &entry.rsrc)?,
            )
        };
        let mut node = Node {
            id: entry.id,
            name,
            entry,
            kind,
            link_count,
            data,
            rsrc,
            content: Content::Plain,
        };
        if node.compressed_flag() {
            node.content = self.load_decmpfs(&node);
        }
        Ok(node)
    }

    fn file_fork(&self, id: u32, fork_type: u8, fd: &ForkData) -> Result<Fork> {
        Fork::build(fd, self.vh.block_size, |start| {
            find_overflow(&self.extents, id, fork_type, start)
        })
    }

    fn load_decmpfs(&self, node: &Node) -> Content {
        let xattr = match self.xattr_raw(node.id, orchardfs_decmpfs::XATTR_NAME) {
            Ok(Some(x)) => x,
            // Flag without attribute: macOS would fail; show the data fork.
            Ok(None) => return Content::Plain,
            Err(e) => {
                return Content::Broken {
                    size: node.data.logical_size,
                    unsupported: false,
                    msg: e.to_string(),
                }
            }
        };
        let rsrc = ForkSource {
            fork: &node.rsrc,
            dev: &*self.dev,
        };
        match Decmpfs::new(&xattr, Some(&rsrc)) {
            Ok(d) => Content::Compressed(Arc::new(d)),
            Err(e) => Content::Broken {
                size: orchardfs_decmpfs::parse_header(&xattr)
                    .map(|h| h.uncompressed_size)
                    .unwrap_or(node.data.logical_size),
                unsupported: matches!(e, Error::Unsupported(_)),
                msg: e.to_string(),
            },
        }
    }

    fn read_compressed(
        &self,
        node: &Node,
        d: &Decmpfs,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let size = d.uncompressed_size();
        let rsrc = ForkSource {
            fork: &node.rsrc,
            dev: &*self.dev,
        };
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset.saturating_add(done as u64);
            if pos >= size {
                break;
            }
            let index = d.chunk_index(pos);
            let (start, _) = d.chunk_range(index);
            let chunk = self.chunks.get_or_decode((u64::from(node.id), index), || {
                d.decode_chunk(index, Some(&rsrc))
            })?;
            let avail = usize::try_from(pos - start)
                .ok()
                .and_then(|w| chunk.get(w..))
                .unwrap_or_default();
            let n = avail.len().min(buf.len() - done);
            if n == 0 {
                return Err(corrupt("decmpfs chunk shorter than expected"));
            }
            buf[done..done + n].copy_from_slice(&avail[..n]);
            done += n;
        }
        Ok(done)
    }

    // ----- extended attributes ---------------------------------------------

    /// Visit attribute records of `file_id` until `f` returns false.
    fn attr_records(
        &self,
        file_id: u32,
        f: &mut dyn FnMut(attributes::Key, attributes::Value) -> Result<bool>,
    ) -> Result<()> {
        let Some(tree) = &self.attributes else {
            return Ok(());
        };
        // First record of this file, whatever its name.
        let mut cmp = |key: &[u8]| -> Result<Ordering> {
            Ok(match attributes::key_file_id(key)?.cmp(&file_id) {
                Ordering::Equal => Ordering::Greater,
                o => o,
            })
        };
        let cur = tree.seek(&mut cmp)?;
        tree.scan(cur, &mut |key, data| {
            let k = attributes::parse_key(key)?;
            if k.file_id != file_id {
                return Ok(false);
            }
            f(k, attributes::parse_value(data)?)
        })
    }

    /// Value of attribute `name` from the attributes file.
    fn xattr_raw(&self, file_id: u32, name: &str) -> Result<Option<Vec<u8>>> {
        let mut found = None;
        let mut overflow: Vec<(u32, [Extent; 8])> = Vec::new();
        self.attr_records(file_id, &mut |k, v| {
            if k.name == name {
                match v {
                    attributes::Value::Extents(e) => overflow.push((k.start_block, e)),
                    attributes::Value::Unknown => {}
                    v if k.start_block == 0 => found = Some(v),
                    _ => {}
                }
            }
            Ok(true)
        })?;
        match found {
            Some(attributes::Value::Inline(d)) => Ok(Some(d)),
            Some(attributes::Value::Fork(fd)) => {
                let fork = Fork::build(&fd, self.vh.block_size, |start| {
                    Ok(overflow.iter().find(|(s, _)| *s == start).map(|(_, e)| *e))
                })?;
                fork.read_all(&*self.dev, MAX_XATTR_SIZE).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// `com.apple.FinderInfo` as macOS reports it: user info plus extended
    /// info, with the date-added, document-ID and generation fields zeroed
    /// and a symlink's type/creator hidden. `None` when all zero.
    fn finder_info(&self, node: &Node) -> Option<Vec<u8>> {
        let mut v = [0u8; 32];
        v[..16].copy_from_slice(&node.entry.user_info);
        v[16..].copy_from_slice(&node.entry.finder_info);
        v[16..24].fill(0);
        v[28..32].fill(0);
        if node.kind == FileKind::Symlink {
            v[..8].fill(0);
        }
        v.iter().any(|&b| b != 0).then(|| v.to_vec())
    }
}

/// Kind of a catalog entry from its BSD mode, falling back to the Finder
/// type for records without BSD info.
fn kind_of(e: &Entry) -> FileKind {
    if e.is_folder {
        return FileKind::Directory;
    }
    match e.bsd.file_mode & S_IFMT {
        S_IFLNK => FileKind::Symlink,
        S_IFREG | S_IFDIR => FileKind::File,
        0 if e.file_type() == catalog::SYMLINK_TYPE && e.creator() == catalog::SYMLINK_CREATOR => {
            FileKind::Symlink
        }
        0 => FileKind::File,
        _ => FileKind::Other,
    }
}

/// HFS+ date (seconds since 1904-01-01 UTC); 0 means "not set".
fn hfs_time(secs: u32) -> Option<SystemTime> {
    if secs == 0 {
        return None;
    }
    let unix = i64::from(secs) - HFS_EPOCH_OFFSET;
    if unix >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(unix.unsigned_abs()))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(unix.unsigned_abs()))
    }
}

impl Filesystem for HfsPlus {
    fn volume_info(&self) -> VolumeInfo {
        let bs = u64::from(self.vh.block_size);
        VolumeInfo {
            fs_type: if self.vh.is_hfsx() {
                FsType::Hfsx
            } else {
                FsType::HfsPlus
            },
            label: self.label.clone(),
            uuid: None,
            total_bytes: u64::from(self.vh.total_blocks) * bs,
            free_bytes: u64::from(self.vh.free_blocks.min(self.vh.total_blocks)) * bs,
            block_size: self.vh.block_size,
            case_sensitive: self.case_sensitive,
        }
    }

    fn root(&self) -> NodeId {
        NodeId::from(ROOT_FOLDER_ID)
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        let p = self.node(parent)?;
        if p.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        let units = unicode::to_catalog_name(name);
        if units.is_empty() || units.len() > 255 {
            return Ok(None);
        }
        match self.catalog_find(p.id, &units)? {
            Some((stored, Record::Entry(e))) if !self.is_hidden(p.id, e.id) => {
                self.dir_entry(&stored, &e).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        let d = self.node(dir)?;
        if d.kind != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        let cs = self.case_sensitive;
        let mut cmp = |key: &[u8]| catalog::compare_key(key, d.id, &[], cs);
        let cur = self.catalog.seek(&mut cmp)?;
        let mut out = Vec::new();
        self.catalog.scan(cur, &mut |key, data| {
            let (parent, name) = catalog::parse_key(key)?;
            if parent != d.id {
                return Ok(false);
            }
            if let Record::Entry(e) = catalog::parse_record(data)? {
                if !self.is_hidden(parent, e.id) {
                    let units: Vec<u16> = bytes::utf16_units(name).collect();
                    out.push(self.dir_entry(&units, &e)?);
                }
            }
            Ok(true)
        })?;
        Ok(out)
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let n = self.node(node)?;
        let e = &n.entry;
        let bs = u64::from(self.vh.block_size);
        let has_bsd = e.bsd.file_mode != 0;
        let default_mode = if e.is_folder { 0o755 } else { 0o644 };
        let dot = n.name.first() == Some(&u16::from(b'.'));
        Ok(Metadata {
            id: NodeId::from(n.id),
            kind: n.kind,
            size: if e.is_folder { 0 } else { n.size() },
            allocated_size: (u64::from(e.data.total_blocks) + u64::from(e.rsrc.total_blocks)) * bs,
            created: hfs_time(e.create_date),
            modified: hfs_time(e.content_mod_date),
            accessed: hfs_time(e.access_date),
            changed: hfs_time(e.attribute_mod_date),
            mode: if has_bsd {
                e.bsd.file_mode & 0o7777
            } else {
                default_mode
            },
            uid: if has_bsd { e.bsd.owner_id } else { UNKNOWN_ID },
            gid: if has_bsd { e.bsd.group_id } else { UNKNOWN_ID },
            link_count: n.link_count,
            hidden: n.id != ROOT_FOLDER_ID
                && (e.finder_flags() & catalog::FINDER_INVISIBLE != 0 || dot),
        })
    }

    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let n = self.node(node)?;
        match n.kind {
            FileKind::Directory => return Err(Error::IsADirectory),
            FileKind::Other => {
                return Err(Error::Unsupported(
                    "reading a device, FIFO or socket".into(),
                ))
            }
            FileKind::File | FileKind::Symlink => {}
        }
        match &n.content {
            Content::Plain => n.data.read_at(&*self.dev, offset, buf),
            Content::Compressed(d) => self.read_compressed(&n, d, offset, buf),
            Content::Broken {
                unsupported, msg, ..
            } => Err(if *unsupported {
                Error::Unsupported(msg.clone())
            } else {
                Error::Corrupt(msg.clone())
            }),
        }
    }

    fn read_link(&self, node: NodeId) -> Result<String> {
        let n = self.node(node)?;
        if n.kind != FileKind::Symlink {
            return Err(Error::Unsupported("not a symbolic link".into()));
        }
        let size = n.size();
        if size > MAX_LINK_SIZE {
            return Err(corrupt("symbolic link target too long"));
        }
        let mut buf = vec![0u8; size as usize];
        let mut done = 0;
        while done < buf.len() {
            let got = self.read(node, done as u64, &mut buf[done..])?;
            if got == 0 {
                return Err(corrupt("symbolic link shorter than its size"));
            }
            done += got;
        }
        String::from_utf8(buf).map_err(|_| corrupt("symbolic link target is not UTF-8"))
    }

    fn list_xattrs(&self, node: NodeId) -> Result<Vec<String>> {
        let n = self.node(node)?;
        let compressed = n.compressed_flag();
        let mut names = Vec::new();
        if self.finder_info(&n).is_some() {
            names.push(XATTR_FINDER_INFO.to_string());
        }
        // macOS hides the decmpfs attribute and resource fork of compressed files.
        if !n.entry.is_folder && n.rsrc.logical_size > 0 && !compressed {
            names.push(XATTR_RESOURCE_FORK.to_string());
        }
        self.attr_records(n.id, &mut |k, v| {
            let data = matches!(v, attributes::Value::Inline(_) | attributes::Value::Fork(_));
            let hidden = compressed && k.name == orchardfs_decmpfs::XATTR_NAME;
            if data && k.start_block == 0 && !hidden && !names.contains(&k.name) {
                names.push(k.name);
            }
            Ok(true)
        })?;
        Ok(names)
    }

    fn get_xattr(&self, node: NodeId, name: &str) -> Result<Option<Vec<u8>>> {
        let n = self.node(node)?;
        match name {
            XATTR_FINDER_INFO => Ok(self.finder_info(&n)),
            XATTR_RESOURCE_FORK => {
                if n.entry.is_folder || n.rsrc.logical_size == 0 {
                    Ok(None)
                } else {
                    n.rsrc.read_all(&*self.dev, MAX_XATTR_SIZE).map(Some)
                }
            }
            _ => self.xattr_raw(n.id, name),
        }
    }
}
