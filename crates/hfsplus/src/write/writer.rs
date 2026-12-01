//! The writer core: volume header fields, operations and commits, forks
//! (allocation, extents overflow, data I/O) and B-tree file growth.

use std::time::{SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{Error, Result};

use crate::bytes::{be_u32, corrupt};
use crate::fork::{DATA_FORK, RESOURCE_FORK};
use crate::volume::{self, parse_extents, Extent, ForkData, VolumeHeader};

use super::alloc::Bitmap;
use super::btree::{Tree, TreeKind};
use super::journal::JournalWriter;
use super::store::Store;

pub const VH_OFF: u64 = 1024;
pub const VH_ATTRIBUTES: u64 = 4;
pub const VH_LAST_MOUNTED: u64 = 8;
pub const VH_MODIFY_DATE: u64 = 20;
pub const VH_FILE_COUNT: u64 = 32;
pub const VH_FOLDER_COUNT: u64 = 36;
pub const VH_FREE_BLOCKS: u64 = 48;
pub const VH_NEXT_ALLOCATION: u64 = 52;
pub const VH_NEXT_CNID: u64 = 64;
pub const VH_WRITE_COUNT: u64 = 68;
pub const VH_FORK_EXTENTS: u64 = 192;
pub const VH_FORK_CATALOG: u64 = 272;
pub const VH_FORK_ATTRIBUTES: u64 = 352;

pub const ATTR_UNMOUNTED: u32 = 1 << 8;
pub const ATTR_INCONSISTENT: u32 = 1 << 14;
pub const MOUNT_HFSJ: u32 = u32::from_be_bytes(*b"HFSJ");
pub const MOUNT_ORCH: u32 = u32::from_be_bytes(*b"ORCH");

pub const EXTENTS_FILE_ID: u32 = 3;
pub const CATALOG_FILE_ID: u32 = 4;
pub const ATTRIBUTES_FILE_ID: u32 = 8;

/// Commit automatically when this much metadata is pending (safe mode).
const SAFE_MODE_PENDING: u64 = 8 << 20;
/// Commit automatically when this many freed extents are quarantined.
const MAX_QUARANTINE: usize = 4096;

/// Seconds from 1904-01-01 to 1970-01-01.
const HFS_EPOCH_OFFSET: u64 = 2_082_844_800;

pub fn hfs_time(t: SystemTime) -> u32 {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs().saturating_add(HFS_EPOCH_OFFSET),
        Err(e) => HFS_EPOCH_OFFSET.saturating_sub(e.duration().as_secs()),
    };
    secs.clamp(1, u64::from(u32::MAX)) as u32
}

pub fn hfs_now() -> u32 {
    hfs_time(SystemTime::now())
}

pub fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

/// How metadata reaches the disk.
pub enum Mode {
    /// Journaled volume: every commit is a journal transaction (`HFSJ`).
    Journal(JournalWriter),
    /// Non-journaled volume: ordered writes, `ORCH` plus the inconsistent
    /// bit while mounted.
    Safe,
}

/// Writer state that an operation may change and a failed operation
/// restores.
#[derive(Clone)]
pub struct WState {
    pub ext: Tree,
    pub cat: Tree,
    pub attr: Option<Tree>,
    pub bitmap: Bitmap,
}

/// A fork being changed: the full extent list plus what was on disk.
#[derive(Debug, Clone)]
pub struct ForkMut {
    pub file_id: u32,
    pub fork_type: u8,
    pub logical: u64,
    pub clump: u32,
    pub extents: Vec<Extent>,
    /// Extents past the first eight as loaded (overflow records).
    loaded_overflow: Vec<Extent>,
}

impl ForkMut {
    pub fn total_blocks(&self) -> u32 {
        self.extents.iter().map(|e| e.count).sum()
    }

    /// `HFSPlusForkData` bytes (first eight extents).
    pub fn to_bytes(&self) -> [u8; 80] {
        let mut b = [0u8; 80];
        b[0..8].copy_from_slice(&self.logical.to_be_bytes());
        b[8..12].copy_from_slice(&self.clump.to_be_bytes());
        b[12..16].copy_from_slice(&self.total_blocks().to_be_bytes());
        for (i, e) in self.extents.iter().take(8).enumerate() {
            b[16 + i * 8..20 + i * 8].copy_from_slice(&e.start.to_be_bytes());
            b[20 + i * 8..24 + i * 8].copy_from_slice(&e.count.to_be_bytes());
        }
        b
    }

    /// Physical `(offset, len)` runs for fork bytes `[off, off + len)`.
    pub fn runs(&self, bs: u32, mut off: u64, mut len: u64) -> Result<Vec<(u64, u64)>> {
        let bs = u64::from(bs);
        let mut out = Vec::new();
        let mut ext_start = 0u64;
        for e in &self.extents {
            if len == 0 {
                break;
            }
            let ext_len = u64::from(e.count) * bs;
            if off < ext_start + ext_len {
                let within = off - ext_start;
                let n = (ext_len - within).min(len);
                out.push((u64::from(e.start) * bs + within, n));
                off += n;
                len -= n;
            }
            ext_start += ext_len;
        }
        if len > 0 {
            return Err(corrupt("fork extents shorter than its size"));
        }
        Ok(out)
    }
}

pub fn extents_key(fork_type: u8, file_id: u32, start: u32) -> Vec<u8> {
    let mut k = vec![fork_type, 0];
    k.extend_from_slice(&file_id.to_be_bytes());
    k.extend_from_slice(&start.to_be_bytes());
    k
}

fn extent_record(ext: &[Extent]) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    for (i, e) in ext.iter().enumerate() {
        b[i * 8..i * 8 + 4].copy_from_slice(&e.start.to_be_bytes());
        b[i * 8 + 4..i * 8 + 8].copy_from_slice(&e.count.to_be_bytes());
    }
    b
}

pub struct Writer {
    pub store: std::sync::Arc<Store>,
    pub mode: Mode,
    pub st: WState,
    pub block_size: u32,
    pub total_blocks: u32,
    pub hfsx: bool,
    /// The mount transaction (unmounted bit cleared) is on disk.
    pub mounted: bool,
    /// The volume was not marked cleanly unmounted when opened (a
    /// journaled volume after a crash): unmount marks it clean even
    /// without changes.
    pub dirty_at_open: bool,
    /// Quarantine at the start of the running operation.
    pub op_quarantine: std::collections::BTreeMap<u32, u32>,
    /// Root entries never shown or changed (private folders, journal).
    pub hidden_root: Vec<u32>,
    /// Folders only the file system changes (private data folders).
    pub protected_dirs: Vec<u32>,
    pub private_files_dir: Option<u32>,
}

impl Writer {
    // ----- volume header ------------------------------------------------------

    pub fn vh_u32(&self, off: u64) -> Result<u32> {
        let mut b = [0u8; 4];
        self.store.read(VH_OFF + off, &mut b)?;
        Ok(u32::from_be_bytes(b))
    }

    pub fn set_vh_u32(&self, off: u64, v: u32) -> Result<()> {
        self.store.write_meta(VH_OFF + off, &v.to_be_bytes())
    }

    pub fn add_vh_u32(&self, off: u64, delta: i64) -> Result<()> {
        let v = i64::from(self.vh_u32(off)?) + delta;
        let v = u32::try_from(v)
            .map_err(|_| corrupt(format!("volume header field {off} out of range")))?;
        self.set_vh_u32(off, v)
    }

    pub fn vh(&self) -> Result<VolumeHeader> {
        volume::read_at(&*self.store, VH_OFF)
    }

    fn vh_raw(&self) -> Result<[u8; 512]> {
        let mut b = [0u8; 512];
        self.store.read(VH_OFF, &mut b)?;
        Ok(b)
    }

    /// Byte offsets of the alternate volume header(s): 1024 bytes before
    /// the end of the partition and of the file system, when different.
    fn avh_offsets(&self) -> Vec<u64> {
        let part = self.store.size_bytes() - 1024;
        let fs = u64::from(self.total_blocks) * u64::from(self.block_size) - 1024;
        if part == fs {
            vec![part]
        } else {
            vec![part, fs]
        }
    }

    // ----- operations and commits -------------------------------------------

    /// End of a successful operation: date the volume header, copy it to
    /// the alternate header, keep the changes for the next commit.
    pub fn finish_op(&mut self) -> Result<()> {
        if self.store.txn_dirty_any() {
            self.set_vh_u32(VH_MODIFY_DATE, hfs_now())?;
            let raw = self.vh_raw()?;
            for off in self.avh_offsets() {
                self.store.write_meta(off, &raw)?;
            }
        }
        if let Mode::Journal(j) = &self.mode {
            let est = j.estimate(self.store.dirty_units(), self.store.dirty_bytes());
            if est > j.max_txn() {
                if self.store.pending_bytes() == 0 {
                    return Err(Error::Unsupported(
                        "operation too large for the volume's journal".into(),
                    ));
                }
                // Commit what came before, without this operation; its own
                // freed blocks stay quarantined.
                let mine: std::collections::BTreeMap<u32, u32> = self
                    .st
                    .bitmap
                    .quarantine
                    .iter()
                    .filter(|(k, v)| self.op_quarantine.get(k) != Some(v))
                    .map(|(&k, &v)| (k, v))
                    .collect();
                self.commit_pending()?;
                self.st.bitmap.quarantine = mine;
                let Mode::Journal(j) = &self.mode else {
                    unreachable!()
                };
                if j.estimate(self.store.dirty_units(), self.store.dirty_bytes()) > j.max_txn() {
                    return Err(Error::Unsupported(
                        "operation too large for the volume's journal".into(),
                    ));
                }
            }
        }
        self.store.finish_op();
        Ok(())
    }

    /// Commit now if enough is pending.
    pub fn maybe_commit(&mut self) -> Result<()> {
        let limit = match &self.mode {
            Mode::Journal(j) => j.max_txn() / 2,
            Mode::Safe => SAFE_MODE_PENDING,
        };
        if self.store.pending_bytes() > limit || self.st.bitmap.quarantine.len() > MAX_QUARANTINE {
            self.commit_pending()?;
        }
        Ok(())
    }

    /// Write all finished operations to the disk, crash-consistently.
    pub fn commit_pending(&mut self) -> Result<()> {
        let units = self.store.pending_units();
        if units.is_empty() {
            self.st.bitmap.quarantine.clear();
            return Ok(());
        }
        match &mut self.mode {
            Mode::Journal(j) => j.commit(&self.store, &units)?,
            Mode::Safe => {
                // Data first, then bitmap, then B-trees, then the volume
                // headers; a flush between steps.
                self.store.flush()?;
                let bitmap = self.st.bitmap.ranges();
                let in_bitmap = |o: u64| bitmap.iter().any(|&(s, l)| o >= s && o < s + l);
                let avh = self.avh_offsets();
                let unit = self.store.unit();
                let is_vh = |o: u64| {
                    (o..o + unit).contains(&VH_OFF)
                        || avh.iter().any(|&a| (o..o + unit).contains(&a))
                };
                let (bm, rest): (Vec<_>, Vec<_>) =
                    units.into_iter().partition(|(o, _)| in_bitmap(*o));
                let (vh, trees): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(o, _)| is_vh(*o));
                for group in [bm, trees, vh] {
                    self.store.write_in_place(&group)?;
                    self.store.flush()?;
                }
            }
        }
        self.store.clear_pending();
        self.st.bitmap.quarantine.clear();
        Ok(())
    }

    // ----- forks --------------------------------------------------------------

    pub fn tree(&self, kind: TreeKind) -> Result<&Tree> {
        match kind {
            TreeKind::Extents => Ok(&self.st.ext),
            TreeKind::Catalog => Ok(&self.st.cat),
            TreeKind::Attributes => self
                .st
                .attr
                .as_ref()
                .ok_or_else(|| corrupt("volume has no attributes file")),
        }
    }

    /// Load a fork from its fork data plus extents overflow records.
    pub fn load_fork(&self, file_id: u32, fork_type: u8, raw: &[u8]) -> Result<ForkMut> {
        let fd = ForkData::parse(raw)?;
        let clump = be_u32(raw, 8)?;
        let mut extents: Vec<Extent> = fd
            .extents
            .iter()
            .take_while(|e| e.count > 0)
            .copied()
            .collect();
        let mut sum: u64 = extents.iter().map(|e| u64::from(e.count)).sum();
        let total = u64::from(fd.total_blocks);
        let mut loaded_overflow = Vec::new();
        let mut guard = 0u64;
        while sum < total {
            guard += 1;
            if extents.len() < 8 || guard > total {
                return Err(corrupt(format!(
                    "fork of file {file_id}: extents cover {sum} of {total} blocks"
                )));
            }
            let start = u32::try_from(sum).map_err(|_| corrupt("fork too large"))?;
            let Some((_, data)) = self
                .st
                .ext
                .find(&self.store, &extents_key(fork_type, file_id, start))?
            else {
                return Err(corrupt(format!(
                    "fork of file {file_id}: overflow extents at block {start} missing"
                )));
            };
            let more: Vec<Extent> = parse_extents(&data)?
                .into_iter()
                .take_while(|e| e.count > 0)
                .collect();
            if more.is_empty() {
                return Err(corrupt("empty extents overflow record"));
            }
            for e in more {
                sum += u64::from(e.count);
                extents.push(e);
                loaded_overflow.push(e);
            }
        }
        if sum != total {
            return Err(corrupt(format!(
                "fork of file {file_id}: extents cover {sum} blocks, totalBlocks {total}"
            )));
        }
        if fd.logical_size > total * u64::from(self.block_size) {
            return Err(corrupt(format!(
                "fork of file {file_id}: logical size larger than its blocks"
            )));
        }
        for e in &extents {
            if u64::from(e.start) + u64::from(e.count) > u64::from(self.total_blocks) {
                return Err(corrupt(format!(
                    "fork of file {file_id}: extent outside the volume"
                )));
            }
        }
        Ok(ForkMut {
            file_id,
            fork_type,
            logical: fd.logical_size,
            clump,
            extents,
            loaded_overflow,
        })
    }

    /// Rewrite the fork's extents overflow records when they changed.
    pub fn save_overflow(&mut self, f: &mut ForkMut) -> Result<()> {
        let new: Vec<Extent> = f.extents.iter().skip(8).copied().collect();
        if new == f.loaded_overflow {
            return Ok(());
        }
        if f.file_id == EXTENTS_FILE_ID {
            return Err(Error::NoSpace);
        }
        let mut keys = Vec::new();
        let (id, ft) = (f.file_id, f.fork_type);
        self.st
            .ext
            .scan_from(&self.store, &extents_key(ft, id, 0), &mut |k, _| {
                if be_u32(k, 2)? != id || k[0] != ft {
                    return Ok(false);
                }
                keys.push(k.to_vec());
                Ok(true)
            })?;
        for k in keys {
            self.st.ext.delete(&self.store, &k)?;
        }
        let mut start: u32 = f.extents.iter().take(8).map(|e| e.count).sum();
        for chunk in new.chunks(8) {
            self.ensure_tree_space(TreeKind::Extents)?;
            self.st.ext.insert(
                &self.store,
                &extents_key(ft, id, start),
                &extent_record(chunk),
            )?;
            start += chunk.iter().map(|e| e.count).sum::<u32>();
        }
        f.loaded_overflow = new;
        Ok(())
    }

    /// Grow the fork to `blocks` allocation blocks; returns the new extents.
    pub fn grow_fork(&mut self, f: &mut ForkMut, blocks: u32, granule: u32) -> Result<Vec<Extent>> {
        let cur = f.total_blocks();
        if blocks <= cur {
            return Ok(Vec::new());
        }
        let want = blocks - cur;
        let near = f.extents.last().map(|e| e.start + e.count);
        let hint = self.vh_u32(VH_NEXT_ALLOCATION)?;
        let got = self
            .st
            .bitmap
            .allocate(&self.store, want, near, hint, granule)?;
        self.add_vh_u32(VH_FREE_BLOCKS, -i64::from(want))?;
        if let Some(l) = got.last() {
            let next = l.start + l.count;
            self.set_vh_u32(
                VH_NEXT_ALLOCATION,
                if next >= self.total_blocks { 0 } else { next },
            )?;
        }
        for e in &got {
            match f.extents.last_mut() {
                Some(l) if l.start + l.count == e.start => l.count += e.count,
                _ => f.extents.push(*e),
            }
        }
        Ok(got)
    }

    /// Shrink the fork to `blocks` allocation blocks, freeing the rest.
    pub fn shrink_fork(&mut self, f: &mut ForkMut, blocks: u32) -> Result<()> {
        let mut kept = 0u32;
        let mut out = Vec::new();
        let mut freed = Vec::new();
        for e in &f.extents {
            if kept >= blocks {
                freed.push(*e);
            } else if kept + e.count > blocks {
                let keep = blocks - kept;
                out.push(Extent {
                    start: e.start,
                    count: keep,
                });
                freed.push(Extent {
                    start: e.start + keep,
                    count: e.count - keep,
                });
                kept = blocks;
            } else {
                out.push(*e);
                kept += e.count;
            }
        }
        f.extents = out;
        for e in freed {
            self.st.bitmap.free(&self.store, e)?;
            self.add_vh_u32(VH_FREE_BLOCKS, i64::from(e.count))?;
        }
        Ok(())
    }

    /// Free every block of a fork and its overflow records.
    pub fn free_fork(&mut self, f: &mut ForkMut) -> Result<()> {
        self.shrink_fork(f, 0)?;
        f.logical = 0;
        self.save_overflow(f)
    }

    /// Zero file bytes `[from, to)` of a fork (blocks must be allocated).
    pub fn zero_range(&self, f: &ForkMut, from: u64, to: u64) -> Result<()> {
        if to <= from {
            return Ok(());
        }
        for (p, n) in f.runs(self.block_size, from, to - from)? {
            self.store.zero_data(p, n)?;
        }
        Ok(())
    }

    pub fn write_fork_data(&self, f: &ForkMut, offset: u64, data: &[u8]) -> Result<()> {
        let mut done = 0usize;
        for (p, n) in f.runs(self.block_size, offset, data.len() as u64)? {
            self.store.write_data(p, &data[done..done + n as usize])?;
            done += n as usize;
        }
        Ok(())
    }

    /// Blocks needed for `len` bytes.
    pub fn blocks_for(&self, len: u64) -> Result<u32> {
        u32::try_from(len.div_ceil(u64::from(self.block_size)))
            .map_err(|_| Error::Unsupported("file larger than the volume format allows".into()))
    }

    // ----- B-tree files -------------------------------------------------------

    fn special_fork_off(kind: TreeKind) -> (u64, u32) {
        match kind {
            TreeKind::Extents => (VH_FORK_EXTENTS, EXTENTS_FILE_ID),
            TreeKind::Catalog => (VH_FORK_CATALOG, CATALOG_FILE_ID),
            TreeKind::Attributes => (VH_FORK_ATTRIBUTES, ATTRIBUTES_FILE_ID),
        }
    }

    /// Make sure the tree has the free nodes an insert may need, growing
    /// its file (zero-filled, whole nodes) when not.
    pub fn ensure_tree_space(&mut self, kind: TreeKind) -> Result<()> {
        let t = self.tree(kind)?;
        let need = t.nodes_for_insert(&self.store)?;
        let h = t.header(&self.store)?;
        if h.free_nodes >= need {
            return Ok(());
        }
        let ns = t.node_size;
        let bs = self.block_size;
        // Every extent a whole number of nodes (fsck E_BTreeSplitNode).
        let granule = (ns / bs).max(1);
        let (vh_off, file_id) = Self::special_fork_off(kind);
        let mut raw = [0u8; 80];
        self.store.read(VH_OFF + vh_off, &mut raw)?;
        let mut fork = self.load_fork(file_id, DATA_FORK, &raw)?;
        let min_bytes = u64::from(need - h.free_nodes) * u64::from(ns);
        let clump = u64::from(fork.clump).min(u64::from(self.total_blocks) * u64::from(bs) / 64);
        let bytes = min_bytes.max(clump);
        let unit_blocks = u64::from(granule);
        let blocks = bytes.div_ceil(u64::from(bs)).div_ceil(unit_blocks) * unit_blocks;
        let total = u64::from(fork.total_blocks()) + blocks;
        let total = u32::try_from(total).map_err(|_| Error::NoSpace)?;
        let new = self.grow_fork(&mut fork, total, granule)?;
        if kind == TreeKind::Extents && fork.extents.len() > 8 {
            return Err(Error::NoSpace);
        }
        for e in &new {
            self.store.zero_data(
                u64::from(e.start) * u64::from(bs),
                u64::from(e.count) * u64::from(bs),
            )?;
        }
        fork.logical = u64::from(fork.total_blocks()) * u64::from(bs);
        self.store.write_meta(VH_OFF + vh_off, &fork.to_bytes())?;
        // The tree must know its new extents before the overflow records
        // (which may live in the tree being grown: never, but the extents
        // tree may grow while they are inserted).
        match kind {
            TreeKind::Extents => self.st.ext.add_space(&self.store, &new)?,
            TreeKind::Catalog => self.st.cat.add_space(&self.store, &new)?,
            TreeKind::Attributes => {
                if let Some(a) = self.st.attr.as_mut() {
                    a.add_space(&self.store, &new)?;
                }
            }
        }
        self.save_overflow(&mut fork)
    }

    /// Insert into a tree after making room.
    pub fn tree_insert(&mut self, kind: TreeKind, key: &[u8], data: &[u8]) -> Result<()> {
        self.ensure_tree_space(kind)?;
        self.tree(kind)?.insert(&self.store, key, data)
    }

    /// Replace a record after making room (a size change reinserts it).
    pub fn tree_replace(&mut self, kind: TreeKind, key: &[u8], data: &[u8]) -> Result<()> {
        self.ensure_tree_space(kind)?;
        self.tree(kind)?.replace(&self.store, key, data)
    }

    pub fn tree_delete(&mut self, kind: TreeKind, key: &[u8]) -> Result<()> {
        self.tree(kind)?.delete(&self.store, key)
    }

    // ----- special-file helpers -----------------------------------------------

    /// Data and resource fork bytes of a catalog file record.
    pub fn record_fork(&self, rec: &[u8], fork_type: u8, file_id: u32) -> Result<ForkMut> {
        let off = if fork_type == RESOURCE_FORK { 168 } else { 88 };
        let raw = rec
            .get(off..off + 80)
            .ok_or_else(|| corrupt("file record truncated"))?;
        self.load_fork(file_id, fork_type, raw)
    }
}
