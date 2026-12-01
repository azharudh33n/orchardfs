//! Catalog operations: create, remove, rename/move, attributes, file data
//! (write, set length, rewrite of compressed files), hard link removal.
//!
//! Every operation keeps the catalog invariants `fsck_hfs` checks: one
//! thread record per file and folder (variable length, pointing at the
//! parent and name), folder valence = children, folder count on folders
//! with `kHFSHasFolderCountMask` (all folders on HFSX), volume file and
//! folder counts, `kHFSHasAttributesMask` matching the attributes file,
//! extents overflow records matching each fork.

use orchardfs_vfs::{DirEntry, Error, FileKind, Result, SetAttributes};

use crate::attributes::{ATTR_EXTENTS, ATTR_FORK};
use crate::bytes::{be_u16, be_u32, corrupt};
use crate::catalog::{
    self, Entry, Record, REC_FILE, REC_FILE_THREAD, REC_FOLDER, REC_FOLDER_THREAD, ROOT_FOLDER_ID,
};
use crate::fork::{DATA_FORK, RESOURCE_FORK};
use crate::unicode;
use crate::volume::{parse_extents, Extent, ForkData};
use crate::{kind_of, HfsPlus};

use super::btree::TreeKind;
use super::writer::{
    hfs_now, hfs_time, unix_now, ForkMut, Writer, VH_FILE_COUNT, VH_FOLDER_COUNT, VH_FREE_BLOCKS,
    VH_NEXT_CNID,
};

// Catalog record field offsets (TN1150 HFSPlusCatalogFolder/File).
const R_FLAGS: usize = 2;
const R_VALENCE: usize = 4;
const R_ID: usize = 8;
const R_CREATE: usize = 12;
const R_CONTENT_MOD: usize = 16;
const R_ATTR_MOD: usize = 20;
const R_ACCESS: usize = 24;
const R_OWNER: usize = 32;
const R_GROUP: usize = 36;
const R_OWNER_FLAGS: usize = 41;
const R_MODE: usize = 42;
const R_SPECIAL: usize = 44;
const R_FINDER_FLAGS: usize = 56;
const R_DATE_ADDED: usize = 68;
const R_FOLDER_COUNT: usize = 84;
const R_DATA_FORK: usize = 88;
const R_RSRC_FORK: usize = 168;
/// Hard link file: first link ID of an indirect node.
const R_FIRST_LINK: usize = 4;

const FOLDER_REC_LEN: usize = 88;
const FILE_REC_LEN: usize = 248;

pub const FLAG_THREAD_EXISTS: u16 = 0x0002;
pub const FLAG_HAS_ATTRIBUTES: u16 = 0x0004;
pub const FLAG_HAS_FOLDER_COUNT: u16 = 0x0010;
pub const FLAG_HAS_DATE_ADDED: u16 = 0x0080;

/// First CNID for user files and folders.
pub const FIRST_USER_CNID: u32 = 16;
/// Refuse new CNIDs this close to wrapping.
const MAX_CNID: u32 = 0xFFFF_FF00;
const UNKNOWN_ID: u32 = 99;
const INVISIBLE: u16 = 0x4000;
const UF_COMPRESSED: u8 = 0x20;
const MAX_PATH_DEPTH: usize = 4096;

fn get_u16(rec: &[u8], off: usize) -> Result<u16> {
    be_u16(rec, off)
}
fn get_u32(rec: &[u8], off: usize) -> Result<u32> {
    be_u32(rec, off)
}
fn put_u16(rec: &mut [u8], off: usize, v: u16) {
    rec[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_u32(rec: &mut [u8], off: usize, v: u32) {
    rec[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

pub fn cat_key(parent: u32, name: &[u16]) -> Vec<u8> {
    let mut k = Vec::with_capacity(6 + name.len() * 2);
    k.extend_from_slice(&parent.to_be_bytes());
    k.extend_from_slice(&(name.len() as u16).to_be_bytes());
    k.extend(name.iter().flat_map(|u| u.to_be_bytes()));
    k
}

/// Thread record: variable length (10 bytes plus the name).
fn thread_record(folder: bool, parent: u32, name: &[u16]) -> Vec<u8> {
    let mut b = vec![0u8; 10];
    put_u16(
        &mut b,
        0,
        if folder {
            REC_FOLDER_THREAD
        } else {
            REC_FILE_THREAD
        },
    );
    put_u32(&mut b, 4, parent);
    put_u16(&mut b, 8, name.len() as u16);
    b.extend(name.iter().flat_map(|u| u.to_be_bytes()));
    b
}

fn attr_key(file_id: u32, name: &[u16], start: u32) -> Vec<u8> {
    let mut k = vec![0u8, 0];
    k.extend_from_slice(&file_id.to_be_bytes());
    k.extend_from_slice(&start.to_be_bytes());
    k.extend_from_slice(&(name.len() as u16).to_be_bytes());
    k.extend(name.iter().flat_map(|u| u.to_be_bytes()));
    k
}

/// Catalog form of a name from Windows: decomposed (TN1150), `:` stored
/// as `/`. Rejects names a Mac cannot have.
pub fn catalog_name(name: &str) -> Result<Vec<u16>> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::InvalidName(format!("{name:?}")));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(Error::InvalidName(format!("{name:?} contains '/' or NUL")));
    }
    let units = unicode::to_catalog_name(name);
    if units.is_empty() || units.len() > 255 {
        return Err(Error::InvalidName(format!(
            "{name:?} is longer than 255 UTF-16 units once decomposed"
        )));
    }
    Ok(units)
}

/// A catalog file or folder record with where it is.
#[derive(Debug, Clone)]
pub struct CatEntry {
    pub parent: u32,
    /// Stored key (without the length field).
    pub key: Vec<u8>,
    pub rec: Vec<u8>,
}

impl CatEntry {
    pub fn id(&self) -> u32 {
        get_u32(&self.rec, R_ID).unwrap_or(0)
    }

    pub fn is_folder(&self) -> bool {
        get_u16(&self.rec, 0).ok() == Some(REC_FOLDER)
    }

    fn flags(&self) -> u16 {
        get_u16(&self.rec, R_FLAGS).unwrap_or(0)
    }

    fn set_flags(&mut self, f: u16) {
        put_u16(&mut self.rec, R_FLAGS, f);
    }

    pub fn entry(&self) -> Result<Entry> {
        match catalog::parse_record(&self.rec)? {
            Record::Entry(e) => Ok(*e),
            Record::Thread { .. } => {
                Err(corrupt("thread record where a file or folder was expected"))
            }
        }
    }

    fn touch(&mut self, content: bool) {
        let now = hfs_now();
        if content {
            put_u32(&mut self.rec, R_CONTENT_MOD, now);
        }
        put_u32(&mut self.rec, R_ATTR_MOD, now);
    }
}

impl Writer {
    // ----- lookups --------------------------------------------------------------

    pub fn find_child(&self, parent: u32, name: &[u16]) -> Result<Option<CatEntry>> {
        let Some((key, rec)) = self.st.cat.find(&self.store, &cat_key(parent, name))? else {
            return Ok(None);
        };
        match catalog::record_type(&rec)? {
            REC_FOLDER | REC_FILE => {}
            _ => return Err(corrupt("thread record under a name key")),
        }
        Ok(Some(CatEntry { parent, key, rec }))
    }

    /// The record of `id`, found through its thread.
    pub fn entry_by_id(&self, id: u32) -> Result<CatEntry> {
        let Some((_, thread)) = self.st.cat.find(&self.store, &cat_key(id, &[]))? else {
            return Err(Error::NotFound);
        };
        let (parent, name) = match catalog::parse_record(&thread)? {
            Record::Thread { parent, name } => (parent, name),
            Record::Entry(_) => {
                return Err(corrupt(format!(
                    "node {id}: record where its thread should be"
                )))
            }
        };
        match self.find_child(parent, &name)? {
            Some(e) if e.id() == id => Ok(e),
            _ => Err(corrupt(format!(
                "thread of node {id} points to a missing record"
            ))),
        }
    }

    fn folder(&self, id: u32) -> Result<CatEntry> {
        let e = self.entry_by_id(id)?;
        if !e.is_folder() {
            return Err(Error::NotADirectory);
        }
        Ok(e)
    }

    pub(crate) fn save_entry(&mut self, e: &CatEntry) -> Result<()> {
        self.tree_replace(TreeKind::Catalog, &e.key, &e.rec)
    }

    /// Parent folders that only the file system itself may change.
    fn check_parent(&self, parent: u32) -> Result<()> {
        if self.protected_dirs.contains(&parent) {
            return Err(Error::ReadOnly("system folder".into()));
        }
        Ok(())
    }

    /// Nodes callers may never address directly: journal files and
    /// private folders.
    fn check_node(&self, id: u32) -> Result<()> {
        if self.hidden_root.contains(&id) || self.protected_dirs.contains(&id) {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn hidden(&self, parent: u32, id: u32) -> bool {
        parent == ROOT_FOLDER_ID && self.hidden_root.contains(&id)
    }

    /// Change a folder's child counts and dates.
    fn adjust_parent(&mut self, parent: u32, child_folder: bool, delta: i64) -> Result<()> {
        let mut p = self.folder(parent)?;
        let valence = i64::from(get_u32(&p.rec, R_VALENCE)?) + delta;
        put_u32(
            &mut p.rec,
            R_VALENCE,
            u32::try_from(valence).map_err(|_| corrupt("folder valence below 0"))?,
        );
        if child_folder && p.flags() & FLAG_HAS_FOLDER_COUNT != 0 {
            let fc = i64::from(get_u32(&p.rec, R_FOLDER_COUNT)?) + delta;
            put_u32(
                &mut p.rec,
                R_FOLDER_COUNT,
                u32::try_from(fc).map_err(|_| corrupt("folder count below 0"))?,
            );
        }
        p.touch(true);
        self.save_entry(&p)
    }

    // ----- create -----------------------------------------------------------

    pub fn create(&mut self, parent: u32, name: &str, folder: bool) -> Result<DirEntry> {
        self.folder(parent)?;
        self.check_parent(parent)?;
        let units = catalog_name(name)?;
        if self.find_child(parent, &units)?.is_some() {
            return Err(Error::AlreadyExists);
        }
        let id = self.vh_u32(VH_NEXT_CNID)?;
        if !(FIRST_USER_CNID..MAX_CNID).contains(&id) {
            return Err(Error::Unsupported("catalog node IDs exhausted".into()));
        }
        self.set_vh_u32(VH_NEXT_CNID, id + 1)?;
        let now = hfs_now();
        let mut rec = vec![0u8; if folder { FOLDER_REC_LEN } else { FILE_REC_LEN }];
        put_u16(&mut rec, 0, if folder { REC_FOLDER } else { REC_FILE });
        let mut flags = FLAG_HAS_DATE_ADDED;
        if folder {
            if self.hfsx {
                flags |= FLAG_HAS_FOLDER_COUNT;
            }
        } else {
            flags |= FLAG_THREAD_EXISTS;
        }
        put_u16(&mut rec, R_FLAGS, flags);
        put_u32(&mut rec, R_ID, id);
        for off in [R_CREATE, R_CONTENT_MOD, R_ATTR_MOD, R_ACCESS] {
            put_u32(&mut rec, off, now);
        }
        // Unknown owner: macOS shows the file as owned by whoever looks.
        put_u32(&mut rec, R_OWNER, UNKNOWN_ID);
        put_u32(&mut rec, R_GROUP, UNKNOWN_ID);
        put_u16(&mut rec, R_MODE, if folder { 0o040755 } else { 0o100644 });
        put_u32(&mut rec, R_DATE_ADDED, unix_now());
        self.tree_insert(TreeKind::Catalog, &cat_key(parent, &units), &rec)?;
        self.tree_insert(
            TreeKind::Catalog,
            &cat_key(id, &[]),
            &thread_record(folder, parent, &units),
        )?;
        self.adjust_parent(parent, folder, 1)?;
        self.add_vh_u32(
            if folder {
                VH_FOLDER_COUNT
            } else {
                VH_FILE_COUNT
            },
            1,
        )?;
        Ok(DirEntry {
            name: unicode::from_catalog_name(&units),
            id: u64::from(id),
            kind: if folder {
                FileKind::Directory
            } else {
                FileKind::File
            },
        })
    }

    // ----- remove -----------------------------------------------------------

    pub fn remove(&mut self, parent: u32, name: &str) -> Result<()> {
        self.folder(parent)?;
        self.check_parent(parent)?;
        let units = catalog_name(name)?;
        let e = self.find_child(parent, &units)?.ok_or(Error::NotFound)?;
        if self.hidden(parent, e.id()) {
            return Err(Error::NotFound);
        }
        self.remove_entry(e)
    }

    /// Remove a catalog file or folder with its forks, attributes and
    /// thread; update parent and volume counts.
    fn remove_entry(&mut self, e: CatEntry) -> Result<()> {
        let id = e.id();
        let entry = e.entry()?;
        let folder = e.is_folder();
        if folder {
            if get_u32(&e.rec, R_VALENCE)? != 0 {
                return Err(Error::NotEmpty);
            }
        } else if entry.is_dir_hard_link() {
            return Err(Error::Unsupported("removing a directory hard link".into()));
        } else if entry.is_file_hard_link() {
            self.unlink_hard_link(&e)?;
        } else {
            self.free_file_forks(&e)?;
        }
        self.delete_attrs(id, None)?;
        self.tree_delete(TreeKind::Catalog, &e.key)?;
        self.tree_delete(TreeKind::Catalog, &cat_key(id, &[]))?;
        self.adjust_parent(e.parent, folder, -1)?;
        self.add_vh_u32(
            if folder {
                VH_FOLDER_COUNT
            } else {
                VH_FILE_COUNT
            },
            -1,
        )
    }

    fn free_file_forks(&mut self, e: &CatEntry) -> Result<()> {
        let id = e.id();
        for ft in [DATA_FORK, RESOURCE_FORK] {
            let mut f = self.record_fork(&e.rec, ft, id)?;
            self.free_fork(&mut f)?;
        }
        Ok(())
    }

    /// Take a file hard link out of its inode's link chain; remove the
    /// inode when it was the last link.
    fn unlink_hard_link(&mut self, link: &CatEntry) -> Result<()> {
        let id = link.id();
        let num = get_u32(&link.rec, R_SPECIAL)?;
        let prev = get_u32(&link.rec, R_OWNER)?;
        let next = get_u32(&link.rec, R_GROUP)?;
        if prev != 0 {
            let mut p = self.entry_by_id(prev)?;
            put_u32(&mut p.rec, R_GROUP, next);
            self.save_entry(&p)?;
        }
        if next != 0 {
            let mut n = self.entry_by_id(next)?;
            put_u32(&mut n.rec, R_OWNER, prev);
            self.save_entry(&n)?;
        }
        let Some(dir) = self.private_files_dir else {
            return Err(corrupt("hard link without the private data folder"));
        };
        let iname: Vec<u16> = format!("iNode{num}").encode_utf16().collect();
        let mut inode = self
            .find_child(dir, &iname)?
            .ok_or_else(|| corrupt(format!("hard link {id}: indirect node {num} missing")))?;
        if get_u32(&inode.rec, R_FIRST_LINK)? == id {
            put_u32(&mut inode.rec, R_FIRST_LINK, next);
        }
        let count = get_u32(&inode.rec, R_SPECIAL)?.saturating_sub(1);
        if count == 0 {
            self.remove_entry(inode)
        } else {
            put_u32(&mut inode.rec, R_SPECIAL, count);
            inode.touch(false);
            self.save_entry(&inode)
        }
    }

    // ----- rename -----------------------------------------------------------

    pub fn rename(
        &mut self,
        parent: u32,
        name: &str,
        new_parent: u32,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        self.folder(parent)?;
        self.check_parent(parent)?;
        self.folder(new_parent)?;
        self.check_parent(new_parent)?;
        let units = catalog_name(name)?;
        let new_units = catalog_name(new_name)?;
        let src = self.find_child(parent, &units)?.ok_or(Error::NotFound)?;
        let id = src.id();
        if self.hidden(parent, id) {
            return Err(Error::NotFound);
        }
        let folder = src.is_folder();
        if src.entry()?.is_dir_hard_link() {
            return Err(Error::Unsupported("moving a directory hard link".into()));
        }
        if folder {
            self.check_not_inside(id, new_parent)?;
        }
        let new_key = cat_key(new_parent, &new_units);
        if let Some(dst) = self.find_child(new_parent, &new_units)? {
            if dst.id() == id {
                if dst.key == new_key {
                    return Ok(());
                }
            } else if !replace || dst.is_folder() || self.hidden(new_parent, dst.id()) {
                return Err(Error::AlreadyExists);
            } else {
                self.remove_entry(dst)?;
            }
        }
        // Reread: removing a sibling hard link may have changed it.
        let mut src = self.entry_by_id(id)?;
        src.touch(false);
        self.tree_delete(TreeKind::Catalog, &src.key)?;
        self.tree_insert(TreeKind::Catalog, &new_key, &src.rec)?;
        self.tree_replace(
            TreeKind::Catalog,
            &cat_key(id, &[]),
            &thread_record(folder, new_parent, &new_units),
        )?;
        if new_parent != parent {
            self.adjust_parent(parent, folder, -1)?;
            self.adjust_parent(new_parent, folder, 1)
        } else {
            self.adjust_parent(parent, folder, 0)
        }
    }

    /// Fail when `dir` is `target` or one of its ancestors.
    fn check_not_inside(&self, dir: u32, target: u32) -> Result<()> {
        let mut cur = target;
        for _ in 0..MAX_PATH_DEPTH {
            if cur == dir {
                return Err(Error::InvalidName(
                    "a folder cannot be moved into itself".into(),
                ));
            }
            if cur == ROOT_FOLDER_ID || cur == 1 {
                return Ok(());
            }
            let Some((_, t)) = self.st.cat.find(&self.store, &cat_key(cur, &[]))? else {
                return Err(corrupt(format!("folder {cur} has no thread record")));
            };
            cur = get_u32(&t, 4)?;
        }
        Err(corrupt("folder hierarchy too deep or looping"))
    }

    // ----- attributes -------------------------------------------------------

    pub fn set_attributes(&mut self, id: u32, a: &SetAttributes) -> Result<()> {
        self.check_node(id)?;
        let mut e = self.entry_by_id(id)?;
        if let Some(t) = a.created {
            put_u32(&mut e.rec, R_CREATE, hfs_time(t));
        }
        if let Some(t) = a.modified {
            put_u32(&mut e.rec, R_CONTENT_MOD, hfs_time(t));
        }
        if let Some(t) = a.accessed {
            put_u32(&mut e.rec, R_ACCESS, hfs_time(t));
        }
        if let Some(h) = a.hidden {
            let f = get_u16(&e.rec, R_FINDER_FLAGS)?;
            put_u16(
                &mut e.rec,
                R_FINDER_FLAGS,
                if h { f | INVISIBLE } else { f & !INVISIBLE },
            );
        }
        put_u32(&mut e.rec, R_ATTR_MOD, hfs_now());
        self.save_entry(&e)
    }

    // ----- file data --------------------------------------------------------

    /// The regular file `id`, decompressed first when compressed.
    fn prepare_file(&mut self, reader: &HfsPlus, id: u32) -> Result<CatEntry> {
        self.check_node(id)?;
        let mut e = self.entry_by_id(id)?;
        if e.is_folder() {
            return Err(Error::IsADirectory);
        }
        let entry = e.entry()?;
        if entry.is_file_hard_link() || entry.is_dir_hard_link() {
            return Err(Error::Unsupported("writing a hard link record".into()));
        }
        match kind_of(&entry) {
            FileKind::File => {}
            FileKind::Symlink => {
                return Err(Error::Unsupported("symbolic links are read-only".into()))
            }
            _ => {
                return Err(Error::Unsupported(
                    "writing a device, FIFO or socket".into(),
                ))
            }
        }
        if e.rec[R_OWNER_FLAGS] & UF_COMPRESSED != 0 {
            self.decompress(reader, &mut e)?;
        }
        Ok(e)
    }

    /// Rewrite a compressed file uncompressed: new data fork, resource
    /// fork and `com.apple.decmpfs` removed, `UF_COMPRESSED` cleared.
    fn decompress(&mut self, reader: &HfsPlus, e: &mut CatEntry) -> Result<()> {
        let id = e.id();
        let size = orchardfs_vfs::Filesystem::metadata(reader, u64::from(id))?.size;
        let old_data = self.record_fork(&e.rec, DATA_FORK, id)?;
        let mut data = old_data.clone();
        data.extents.clear();
        data.logical = 0;
        let blocks = self.blocks_for(size)?;
        self.grow_fork(&mut data, blocks, 1)?;
        // Read everything before freeing anything the reader may use.
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        while off < size {
            let want = (size - off).min(buf.len() as u64) as usize;
            let n = orchardfs_vfs::Filesystem::read(reader, u64::from(id), off, &mut buf[..want])?;
            if n == 0 {
                return Err(corrupt("compressed file shorter than its size"));
            }
            self.write_fork_data(&data, off, &buf[..n])?;
            off += n as u64;
        }
        data.logical = size;
        let mut freed = old_data;
        self.shrink_fork(&mut freed, 0)?;
        self.save_overflow(&mut data)?;
        let mut rsrc = self.record_fork(&e.rec, RESOURCE_FORK, id)?;
        self.free_fork(&mut rsrc)?;
        e.rec[R_DATA_FORK..R_DATA_FORK + 80].copy_from_slice(&data.to_bytes());
        e.rec[R_RSRC_FORK..R_RSRC_FORK + 80].copy_from_slice(&rsrc.to_bytes());
        e.rec[R_OWNER_FLAGS] &= !UF_COMPRESSED;
        self.delete_attrs(id, Some(orchardfs_decmpfs::XATTR_NAME))?;
        if !self.has_attrs(id)? {
            let f = e.flags() & !FLAG_HAS_ATTRIBUTES;
            e.set_flags(f);
        }
        e.touch(true);
        self.save_entry(e)
    }

    pub fn write(&mut self, reader: &HfsPlus, id: u32, offset: u64, data: &[u8]) -> Result<usize> {
        let mut e = self.prepare_file(reader, id)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Unsupported("offset too large".into()))?;
        let mut f = self.record_fork(&e.rec, DATA_FORK, id)?;
        let old = f.logical;
        let new_len = old.max(end);
        let blocks = self.blocks_for(new_len)?;
        self.grow_fork(&mut f, blocks, 1)?;
        if offset > old {
            self.zero_range(&f, old, offset)?;
        }
        self.write_fork_data(&f, offset, data)?;
        f.logical = new_len;
        self.store_data_fork(&mut e, &mut f)?;
        Ok(data.len())
    }

    pub fn set_len(&mut self, reader: &HfsPlus, id: u32, len: u64) -> Result<()> {
        let mut e = self.prepare_file(reader, id)?;
        let mut f = self.record_fork(&e.rec, DATA_FORK, id)?;
        let old = f.logical;
        let blocks = self.blocks_for(len)?;
        if len < old {
            self.shrink_fork(&mut f, blocks)?;
        } else if len > old {
            self.grow_fork(&mut f, blocks, 1)?;
            self.zero_range(&f, old, len)?;
        } else {
            return Ok(());
        }
        f.logical = len;
        self.store_data_fork(&mut e, &mut f)
    }

    fn store_data_fork(&mut self, e: &mut CatEntry, f: &mut ForkMut) -> Result<()> {
        self.save_overflow(f)?;
        e.rec[R_DATA_FORK..R_DATA_FORK + 80].copy_from_slice(&f.to_bytes());
        e.touch(true);
        self.save_entry(e)
    }

    // ----- extended attributes (deletion only) --------------------------------

    /// Delete the attribute records of `file_id` (only those named `only`
    /// when given), freeing attribute fork blocks.
    fn delete_attrs(&mut self, file_id: u32, only: Option<&str>) -> Result<()> {
        let Some(t) = &self.st.attr else {
            return Ok(());
        };
        let mut recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        t.scan_from(&self.store, &attr_key(file_id, &[], 0), &mut |k, d| {
            if crate::attributes::key_file_id(k)? != file_id {
                return Ok(false);
            }
            recs.push((k.to_vec(), d.to_vec()));
            Ok(true)
        })?;
        for (k, d) in recs {
            let key = crate::attributes::parse_key(&k)?;
            if only.is_some_and(|n| n != key.name) {
                continue;
            }
            let extents: Vec<Extent> = match be_u32(&d, 0)? {
                ATTR_FORK => ForkData::parse(crate::bytes::slice(&d, 8, 80)?)?
                    .extents
                    .to_vec(),
                ATTR_EXTENTS => parse_extents(crate::bytes::slice(&d, 8, 64)?)?.to_vec(),
                _ => Vec::new(),
            };
            for e in extents.into_iter().filter(|e| e.count > 0) {
                self.st.bitmap.free(&self.store, e)?;
                self.add_vh_u32(VH_FREE_BLOCKS, i64::from(e.count))?;
            }
            self.tree_delete(TreeKind::Attributes, &k)?;
        }
        Ok(())
    }

    fn has_attrs(&self, file_id: u32) -> Result<bool> {
        let Some(t) = &self.st.attr else {
            return Ok(false);
        };
        let mut found = false;
        t.scan_from(&self.store, &attr_key(file_id, &[], 0), &mut |k, _| {
            found = crate::attributes::key_file_id(k)? == file_id;
            Ok(false)
        })?;
        Ok(found)
    }
}
