//! One APFS volume exposed through [`orchardfs_vfs::Filesystem`].

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use orchardfs_vfs::{
    DirEntry, Error, FileKind, Filesystem, FsType, Metadata, NodeId, Result, VolumeInfo,
};

use crate::btree::{BTree, Resolver, Visit};
use crate::bytes::{corrupt, u64_at};
use crate::compress;
use crate::container::{ApfsSuperblock, APFS_INCOMPAT_NORMALIZATION_INSENSITIVE};
use crate::crypto::{block_unit, XtsKey, XTS_UNIT};
use crate::names::{canonical, name_hash};
use crate::object::{Store, OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK};
use crate::omap::ObjectMap;
use crate::records::{
    drec_key_hash, jkey, ns_to_time, DirRecord, Extent, Inode, SiblingLink, Xattr, XattrData,
    APFS_TYPE_DIR_REC, APFS_TYPE_FILE_EXTENT, APFS_TYPE_INODE, APFS_TYPE_SIBLING_LINK,
    APFS_TYPE_XATTR, XATTR_FILE_SYSTEM_OWNED,
};

/// Inode number of the root directory.
pub const ROOT_DIR_INO_NUM: u64 = 2;

pub(crate) const SYMLINK_EA_NAME: &str = "com.apple.fs.symlink";
pub(crate) const DECMPFS_EA_NAME: &str = "com.apple.decmpfs";
pub(crate) const RESOURCE_FORK_EA_NAME: &str = "com.apple.ResourceFork";

const UF_COMPRESSED: u32 = 0x0000_0020;
const UF_HIDDEN: u32 = 0x0000_8000;

/// Largest xattr or symlink value we materialize in memory.
const MAX_XATTR_BYTES: u64 = 256 << 20;
/// Extent lists kept in the per-volume cache before it is cleared.
const EXTENT_CACHE_LIMIT: usize = 256;

/// A read-only APFS volume (current state or a snapshot).
pub struct ApfsVolume {
    store: Arc<Store>,
    /// Volume encryption key of an unlocked encrypted volume.
    key: Option<Arc<XtsKey>>,
    tree: BTree,
    fext: Option<BTree>,
    case_insensitive: bool,
    hashed_names: bool,
    info: VolumeInfo,
    extents: Mutex<HashMap<u64, Arc<Vec<Extent>>>>,
    pub(crate) decmpfs_cache: compress::Cache,
    /// Name-hash variant confirmed by a successful hashed lookup:
    /// 0 unknown, 1 without terminator, 2 with terminator.
    hash_mode: AtomicU8,
}

impl std::fmt::Debug for ApfsVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApfsVolume")
            .field("info", &self.info)
            .finish()
    }
}

fn locator(storage_type: u32, virt: &Resolver) -> Resolver {
    if storage_type & OBJ_STORAGETYPE_MASK == OBJ_PHYSICAL {
        Resolver::Physical
    } else {
        virt.clone()
    }
}

impl ApfsVolume {
    /// `trees` supplies the tree roots (current or snapshot superblock);
    /// `meta` supplies name, flags and uuid (always the current superblock).
    pub(crate) fn new(
        store: Arc<Store>,
        trees: ApfsSuperblock,
        meta: &ApfsSuperblock,
        omap: Arc<ObjectMap>,
        xid: u64,
        (total_bytes, free_bytes): (u64, u64),
        key: Option<Arc<XtsKey>>,
    ) -> Result<Self> {
        let virt = Resolver::Virtual {
            omap,
            xid,
            key: key.clone(),
        };
        let tree = BTree::open(
            store.clone(),
            trees.root_tree_oid,
            &locator(trees.root_tree_type, &virt),
            Some(virt.clone()),
        )?;
        let fext = match trees.fext_tree_oid {
            0 => None,
            oid => Some(BTree::open(
                store.clone(),
                oid,
                &locator(trees.fext_tree_type, &virt),
                Some(virt.clone()),
            )?),
        };
        let case_insensitive = meta.case_insensitive();
        let info = VolumeInfo {
            fs_type: FsType::Apfs,
            label: meta.name.clone(),
            uuid: Some(meta.uuid),
            total_bytes,
            free_bytes,
            block_size: store.block_size,
            case_sensitive: !case_insensitive,
        };
        let vol = Self {
            store,
            key,
            tree,
            fext,
            case_insensitive,
            hashed_names: case_insensitive
                || meta.incompat & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE != 0,
            info,
            extents: Mutex::new(HashMap::new()),
            decmpfs_cache: compress::Cache::default(),
            hash_mode: AtomicU8::new(0),
        };
        match vol.inode(ROOT_DIR_INO_NUM) {
            Ok(root) if root.kind() == FileKind::Directory => {}
            Ok(_) => return Err(corrupt("root inode is not a directory")),
            Err(Error::NotFound) => return Err(corrupt("root directory inode is missing")),
            Err(e) => return Err(e),
        }
        Ok(vol)
    }

    /// Visit records with object id `oid` and type `kind`.
    fn records(&self, oid: u64, kind: u8, visit: &mut Visit<'_>) -> Result<()> {
        self.tree.scan(&|k| Ok(jkey(k)?.cmp(&(oid, kind))), visit)
    }

    pub(crate) fn inode(&self, id: u64) -> Result<Inode> {
        let mut found = None;
        self.records(id, APFS_TYPE_INODE, &mut |_, v| {
            found = Some(Inode::parse(id, v)?);
            Ok(false)
        })?;
        found.ok_or(Error::NotFound)
    }

    fn dir_inode(&self, id: u64) -> Result<Inode> {
        let ino = self.inode(id)?;
        if ino.kind() != FileKind::Directory {
            return Err(Error::NotADirectory);
        }
        Ok(ino)
    }

    fn dir_records(&self, dir: u64) -> Result<Vec<DirRecord>> {
        let mut out = Vec::new();
        self.records(dir, APFS_TYPE_DIR_REC, &mut |k, v| {
            out.push(DirRecord::parse(k, v, self.hashed_names)?);
            Ok(true)
        })?;
        Ok(out)
    }

    pub(crate) fn xattrs(&self, id: u64) -> Result<Vec<Xattr>> {
        let mut out = Vec::new();
        self.records(id, APFS_TYPE_XATTR, &mut |k, v| {
            out.push(Xattr::parse(k, v)?);
            Ok(true)
        })?;
        Ok(out)
    }

    pub(crate) fn xattr_value(&self, x: &Xattr) -> Result<Vec<u8>> {
        match &x.data {
            XattrData::Embedded(d) => Ok(d.clone()),
            XattrData::Stream { oid, size } => {
                if *size > MAX_XATTR_BYTES {
                    return Err(Error::Unsupported(format!(
                        "xattr {:?} of {size} bytes is too large",
                        x.name
                    )));
                }
                let mut buf = vec![0u8; *size as usize];
                let n = self.read_stream(*oid, *size, 0, &mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
        }
    }

    pub(crate) fn find_xattr(&self, id: u64, name: &str) -> Result<Option<Xattr>> {
        Ok(self.xattrs(id)?.into_iter().find(|x| x.name == name))
    }

    /// All names of a (hard-linked) inode as sibling links.
    pub fn sibling_links(&self, node: NodeId) -> Result<Vec<SiblingLink>> {
        let mut out = Vec::new();
        self.records(node, APFS_TYPE_SIBLING_LINK, &mut |k, v| {
            out.push(SiblingLink::parse(k, v)?);
            Ok(true)
        })?;
        Ok(out)
    }

    /// Sorted extent list of a data stream, cached.
    fn extents(&self, stream: u64) -> Result<Arc<Vec<Extent>>> {
        if let Some(e) = self
            .extents
            .lock()
            .ok()
            .and_then(|m| m.get(&stream).cloned())
        {
            return Ok(e);
        }
        let mut list = Vec::new();
        // Sealed volumes keep file extents in a separate tree; fall back to
        // the file-system tree when it has none for this stream.
        if let Some(fext) = &self.fext {
            fext.scan(&|k| Ok(u64_at(k, 0)?.cmp(&stream)), &mut |k, v| {
                list.push(Extent::parse_fext(k, v)?);
                Ok(true)
            })?;
        }
        if list.is_empty() {
            self.records(stream, APFS_TYPE_FILE_EXTENT, &mut |k, v| {
                list.push(Extent::parse_fs(k, v)?);
                Ok(true)
            })?;
        }
        list.sort_by_key(|e| e.logical);
        let list = Arc::new(list);
        if let Ok(mut m) = self.extents.lock() {
            if m.len() >= EXTENT_CACHE_LIMIT {
                m.clear();
            }
            m.insert(stream, list.clone());
        }
        Ok(list)
    }

    /// Read from data stream `stream` of logical size `size`. Holes and
    /// ranges without an extent read as zeros.
    pub(crate) fn read_stream(
        &self,
        stream: u64,
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(size - offset) as usize;
        let end = offset + n as u64;
        let out = &mut buf[..n];
        out.fill(0);
        let extents = self.extents(stream)?;
        let first = extents.partition_point(|e| e.logical.saturating_add(e.len) <= offset);
        let bs = self.store.bs();
        for e in extents.iter().skip(first) {
            if e.logical >= end {
                break;
            }
            let lo = e.logical.max(offset);
            let hi = e.logical.saturating_add(e.len).min(end);
            if hi <= lo || e.phys == 0 {
                continue;
            }
            let dev_off = e
                .phys
                .checked_mul(bs)
                .and_then(|p| p.checked_add(lo - e.logical))
                .ok_or_else(|| corrupt(format!("extent at block {:#x} overflows", e.phys)))?;
            let range = (lo - offset) as usize..(hi - offset) as usize;
            match &self.key {
                None => self.store.read_at(dev_off, &mut out[range])?,
                Some(key) => self.read_encrypted(key, e, lo - e.logical, &mut out[range])?,
            }
        }
        Ok(n)
    }

    /// Fill `out` with plaintext from byte `rel` of extent `e` of an
    /// encrypted volume. Whole 512-byte units are read and decrypted.
    ///
    /// `crypto_id` is the tweak base in container blocks (the extent's
    /// physical block when it was first written; it stays with the data if
    /// the extent moves), so unit `i` of the extent uses tweak
    /// `crypto_id * (block_size / 512) + i`, matching the tweak of metadata
    /// blocks, which is their own physical 512-byte unit number.
    fn read_encrypted(&self, key: &XtsKey, e: &Extent, rel: u64, out: &mut [u8]) -> Result<()> {
        let tweak = e
            .crypto_id
            .ok_or_else(|| Error::Unsupported("encrypted extent without a crypto id".into()))?;
        let unit = XTS_UNIT as u64;
        let first = rel / unit;
        let start = first * unit;
        let end = (rel + out.len() as u64).next_multiple_of(unit);
        let dev_off = e
            .phys
            .checked_mul(self.store.bs())
            .and_then(|p| p.checked_add(start))
            .ok_or_else(|| corrupt(format!("extent at block {:#x} overflows", e.phys)))?;
        let mut buf = vec![0u8; (end - start) as usize];
        self.store.read_at(dev_off, &mut buf)?;
        key.decrypt(
            &mut buf,
            block_unit(tweak, self.store.bs()) + u128::from(first),
        )?;
        let skip = (rel - start) as usize;
        out.copy_from_slice(&buf[skip..skip + out.len()]);
        Ok(())
    }

    /// `(compression type, uncompressed size)` for a compressed file.
    pub(crate) fn decmpfs_header(&self, ino: &Inode) -> Result<Option<compress::Header>> {
        if ino.bsd_flags & UF_COMPRESSED == 0 || ino.kind() != FileKind::File {
            return Ok(None);
        }
        match self.find_xattr(ino.id, DECMPFS_EA_NAME)? {
            Some(x) => compress::Header::parse(&self.xattr_value(&x)?).map(Some),
            None => Ok(None),
        }
    }

    fn file_size(&self, ino: &Inode) -> Result<u64> {
        Ok(match ino.kind() {
            FileKind::File => match self.decmpfs_header(ino)? {
                Some(h) => h.size,
                None => ino.dstream.map_or(0, |d| d.size),
            },
            FileKind::Symlink => self.read_link(ino.id).map_or(0, |t| t.len() as u64),
            _ => 0,
        })
    }

    /// Search the directory's hash bucket for `name`. Returns the record
    /// and whether the miss is authoritative (hash variant confirmed and the
    /// name is ASCII, so normalization and folding cannot differ).
    fn lookup_hashed(
        &self,
        dir: u64,
        name: &str,
        target: &str,
    ) -> Result<(Option<DirRecord>, bool)> {
        let mode = self.hash_mode.load(AtomicOrdering::Relaxed);
        let variants: &[bool] = match mode {
            1 => &[false],
            2 => &[true],
            _ => &[false, true],
        };
        for &with_nul in variants {
            let hash = name_hash(name, self.case_insensitive, with_nul);
            let mut found = None;
            self.tree.scan(
                &|k| {
                    Ok(match jkey(k)?.cmp(&(dir, APFS_TYPE_DIR_REC)) {
                        Ordering::Equal => drec_key_hash(k)?.cmp(&hash),
                        other => other,
                    })
                },
                &mut |k, v| {
                    let rec = DirRecord::parse(k, v, true)?;
                    if canonical(&rec.name, self.case_insensitive) == target {
                        found = Some(rec);
                        return Ok(false);
                    }
                    Ok(true)
                },
            )?;
            if found.is_some() {
                self.hash_mode
                    .store(if with_nul { 2 } else { 1 }, AtomicOrdering::Relaxed);
                return Ok((found, false));
            }
        }
        Ok((None, mode != 0 && name.is_ascii()))
    }

    fn lookup_linear(&self, dir: u64, name: &str, target: &str) -> Result<Option<DirRecord>> {
        let mut by_form = None;
        for rec in self.dir_records(dir)? {
            if rec.name == name {
                return Ok(Some(rec));
            }
            if by_form.is_none() && canonical(&rec.name, self.case_insensitive) == target {
                by_form = Some(rec);
            }
        }
        Ok(by_form)
    }
}

fn dir_entry(rec: DirRecord) -> DirEntry {
    DirEntry {
        name: rec.name,
        id: rec.file_id,
        kind: rec.kind,
    }
}

impl Filesystem for ApfsVolume {
    fn volume_info(&self) -> VolumeInfo {
        self.info.clone()
    }

    fn root(&self) -> NodeId {
        ROOT_DIR_INO_NUM
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        self.dir_inode(parent)?;
        if name.is_empty() || name.len() > 1023 {
            return Ok(None);
        }
        let target = canonical(name, self.case_insensitive);
        if self.hashed_names {
            match self.lookup_hashed(parent, name, &target)? {
                (Some(rec), _) => return Ok(Some(dir_entry(rec))),
                (None, true) => return Ok(None),
                (None, false) => {}
            }
        }
        // Fallback: a linear scan, so lookup never depends on the hash
        // details being right (used until a hashed hit confirms them, and
        // always for non-ASCII names).
        Ok(self.lookup_linear(parent, name, &target)?.map(dir_entry))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        self.dir_inode(dir)?;
        Ok(self.dir_records(dir)?.into_iter().map(dir_entry).collect())
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let ino = self.inode(node)?;
        let kind = ino.kind();
        let size = self.file_size(&ino)?;
        let starts_with_dot = ino.name.as_deref().is_some_and(|n| n.starts_with('.'));
        Ok(Metadata {
            id: node,
            kind,
            size,
            allocated_size: ino.dstream.map_or(0, |d| d.alloced_size),
            created: ns_to_time(ino.create_time),
            modified: ns_to_time(ino.mod_time),
            accessed: ns_to_time(ino.access_time),
            changed: ns_to_time(ino.change_time),
            mode: ino.mode & 0o7777,
            uid: ino.uid,
            gid: ino.gid,
            link_count: match kind {
                FileKind::Directory => 1,
                _ => ino.nchildren_or_nlink.max(1) as u32,
            },
            hidden: ino.bsd_flags & UF_HIDDEN != 0 || starts_with_dot,
        })
    }

    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let ino = self.inode(node)?;
        match ino.kind() {
            FileKind::File => {}
            FileKind::Directory => return Err(Error::IsADirectory),
            _ => {
                return Err(Error::Unsupported(
                    "reading data of a non-regular file".into(),
                ))
            }
        }
        if let Some(h) = self.decmpfs_header(&ino)? {
            return compress::read(self, &ino, &h, offset, buf);
        }
        let size = ino.dstream.map_or(0, |d| d.size);
        self.read_stream(ino.private_id, size, offset, buf)
    }

    fn read_link(&self, node: NodeId) -> Result<String> {
        let ino = self.inode(node)?;
        if ino.kind() != FileKind::Symlink {
            return Err(Error::Unsupported("not a symbolic link".into()));
        }
        let x = self
            .find_xattr(node, SYMLINK_EA_NAME)?
            .ok_or_else(|| corrupt(format!("symlink {node:#x} has no target")))?;
        let raw = self.xattr_value(&x)?;
        Ok(crate::bytes::c_string(&raw))
    }

    fn list_xattrs(&self, node: NodeId) -> Result<Vec<String>> {
        let ino = self.inode(node)?;
        let compressed = ino.bsd_flags & UF_COMPRESSED != 0;
        Ok(self
            .xattrs(node)?
            .into_iter()
            .filter(|x| x.flags & XATTR_FILE_SYSTEM_OWNED == 0 && x.name != SYMLINK_EA_NAME)
            .filter(|x| {
                !(compressed && (x.name == DECMPFS_EA_NAME || x.name == RESOURCE_FORK_EA_NAME))
            })
            .map(|x| x.name)
            .collect())
    }

    fn get_xattr(&self, node: NodeId, name: &str) -> Result<Option<Vec<u8>>> {
        self.inode(node)?;
        match self.find_xattr(node, name)? {
            Some(x) => self.xattr_value(&x).map(Some),
            None => Ok(None),
        }
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<ApfsVolume>();
    check::<crate::Container>();
}
