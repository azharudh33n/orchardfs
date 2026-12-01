//! Container superblock, checkpoint selection and volume enumeration.

use std::sync::Arc;
use std::time::SystemTime;

use orchardfs_vfs::{BlockDevice, Error, Result};

use crate::btree::{BTree, Resolver};
use crate::bytes::{c_string, corrupt, slice, u16_at, u32_at, u64_at, uuid_at};
use crate::crypto::XtsKey;
use crate::keybag::{self, Locker};
use crate::object::{
    check_object, checksum_ok, ObjHeader, Store, OBJECT_TYPE_CHECKPOINT_MAP, OBJECT_TYPE_FS,
    OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_SPACEMAN, OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK,
};
use crate::omap::{ObjectMap, OMAP_VAL_ENCRYPTED};
use crate::records::{jkey, ns_to_time, APFS_TYPE_SNAP_METADATA};
use crate::volume::ApfsVolume;

const NX_MAGIC: u32 = u32::from_le_bytes(*b"NXSB");
const APFS_MAGIC: u32 = u32::from_le_bytes(*b"APSB");
const NX_MAX_FILE_SYSTEMS: usize = 100;
const NX_INCOMPAT_FUSION: u64 = 0x100;
const CHECKPOINT_MAP_LAST: u32 = 0x1;
const MIN_BLOCK_SIZE: u32 = 4096;
const MAX_BLOCK_SIZE: u32 = 65536;
/// Largest checkpoint descriptor area we scan, in bytes. macOS makes areas
/// of a few hundred blocks at most; 32 MiB is 8,192 blocks of 4 KiB.
const MAX_DESC_AREA_BYTES: u64 = 32 << 20;
/// Most bytes read while choosing a checkpoint: the descriptor scan plus the
/// mapping blocks of every candidate tried. Bounds the I/O and CPU a hostile
/// descriptor area (many candidates with long, almost valid ranges) can cost.
const MAX_CHECKPOINT_READ_BYTES: u64 = 64 << 20;

pub(crate) const APFS_FS_UNENCRYPTED: u64 = 0x1;
pub(crate) const APFS_FS_ONEKEY: u64 = 0x8;
pub(crate) const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
pub(crate) const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
pub(crate) const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;

/// Fields of `nx_superblock_t` that the reader uses.
#[derive(Debug, Clone)]
pub(crate) struct NxSuperblock {
    pub xid: u64,
    pub block_size: u32,
    pub block_count: u64,
    pub incompat: u64,
    pub uuid: [u8; 16],
    pub desc_blocks: u32,
    pub desc_base: u64,
    pub desc_index: u32,
    pub desc_len: u32,
    pub spaceman_oid: u64,
    pub omap_oid: u64,
    /// Non-zero entries of `nx_fs_oid`, with their slot index.
    pub fs_oids: Vec<(usize, u64)>,
    /// `nx_keylocker`: start block and block count of the container keybag.
    pub keylocker: (u64, u64),
}

impl NxSuperblock {
    fn parse(b: &[u8]) -> Result<Self> {
        if u32_at(b, 32)? != NX_MAGIC {
            return Err(corrupt("container superblock magic is not NXSB"));
        }
        let max_fs = (u32_at(b, 180)? as usize).min(NX_MAX_FILE_SYSTEMS);
        let mut fs_oids = Vec::new();
        for i in 0..max_fs {
            let oid = u64_at(b, 184 + 8 * i)?;
            if oid != 0 {
                fs_oids.push((i, oid));
            }
        }
        Ok(Self {
            xid: ObjHeader::parse(b)?.xid,
            block_size: u32_at(b, 36)?,
            block_count: u64_at(b, 40)?,
            incompat: u64_at(b, 64)?,
            uuid: uuid_at(b, 72)?,
            desc_blocks: u32_at(b, 104)?,
            desc_base: u64_at(b, 112)?,
            desc_index: u32_at(b, 136)?,
            desc_len: u32_at(b, 140)?,
            spaceman_oid: u64_at(b, 152)?,
            omap_oid: u64_at(b, 160)?,
            fs_oids,
            keylocker: (u64_at(b, 1296)?, u64_at(b, 1304)?),
        })
    }
}

/// One entry of a checkpoint-mapping block (`checkpoint_mapping_t`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CheckpointMapping {
    pub obj_type: u32,
    pub size: u32,
    pub oid: u64,
    pub paddr: u64,
}

/// Fields of `apfs_superblock_t` that the reader uses.
#[derive(Debug, Clone)]
pub(crate) struct ApfsSuperblock {
    pub incompat: u64,
    pub fs_alloc_count: u64,
    pub quota_block_count: u64,
    pub root_tree_type: u32,
    pub snap_meta_tree_type: u32,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub num_snapshots: u64,
    pub uuid: [u8; 16],
    pub fs_flags: u64,
    pub name: String,
    pub role: u16,
    pub fext_tree_oid: u64,
    pub fext_tree_type: u32,
}

impl ApfsSuperblock {
    pub(crate) fn parse(b: &[u8]) -> Result<Self> {
        if u32_at(b, 32)? != APFS_MAGIC {
            return Err(corrupt("volume superblock magic is not APSB"));
        }
        Ok(Self {
            incompat: u64_at(b, 56)?,
            quota_block_count: u64_at(b, 80)?,
            fs_alloc_count: u64_at(b, 88)?,
            root_tree_type: u32_at(b, 116)?,
            snap_meta_tree_type: u32_at(b, 124)?,
            omap_oid: u64_at(b, 128)?,
            root_tree_oid: u64_at(b, 136)?,
            snap_meta_tree_oid: u64_at(b, 152)?,
            num_snapshots: u64_at(b, 216)?,
            uuid: uuid_at(b, 240)?,
            fs_flags: u64_at(b, 264)?,
            name: c_string(slice(b, 704, 256)?),
            role: u16_at(b, 964)?,
            fext_tree_oid: u64_at(b, 1032)?,
            fext_tree_type: u32_at(b, 1040)?,
        })
    }

    pub(crate) fn encrypted(&self) -> bool {
        self.fs_flags & APFS_FS_UNENCRYPTED == 0
    }

    pub(crate) fn case_insensitive(&self) -> bool {
        self.incompat & APFS_INCOMPAT_CASE_INSENSITIVE != 0
    }
}

/// Summary of one volume in a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeSummary {
    /// Slot in the container's volume array; pass to [`Container::open_volume`].
    pub index: usize,
    pub name: String,
    pub uuid: [u8; 16],
    /// Raw `apfs_role` value (see [`role_name`]).
    pub role: u16,
    pub encrypted: bool,
    pub case_sensitive: bool,
    pub sealed: bool,
    /// Bytes allocated by this volume.
    pub used_bytes: u64,
    pub snapshot_count: u64,
}

/// Human-readable name of an `apfs_role` value.
pub fn role_name(role: u16) -> &'static str {
    match role {
        0x0000 => "none",
        0x0001 => "system",
        0x0002 => "user",
        0x0004 => "recovery",
        0x0008 => "vm",
        0x0010 => "preboot",
        0x0020 => "installer",
        0x0040 => "data",
        0x0080 => "baseband",
        0x00c0 => "update",
        0x0100 => "xart",
        0x0140 => "hardware",
        0x0180 => "backup",
        0x01c0 => "sidecar",
        0x0240 => "enterprise",
        0x02c0 => "prelogin",
        _ => "unknown",
    }
}

/// One snapshot of a volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Transaction id of the snapshot; pass to [`Container::open_volume_at_snapshot`].
    pub xid: u64,
    pub name: String,
    pub created: Option<SystemTime>,
    pub(crate) sblock_oid: u64,
}

/// An open APFS container (the newest valid checkpoint).
pub struct Container {
    store: Arc<Store>,
    nx: NxSuperblock,
    mappings: Vec<CheckpointMapping>,
    omap: Arc<ObjectMap>,
    volumes: Vec<VolumeSummary>,
}

impl std::fmt::Debug for Container {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Container")
            .field("xid", &self.nx.xid)
            .field("volumes", &self.volumes)
            .finish()
    }
}

impl Container {
    /// Open the container whose superblock is at byte 0 of `dev`.
    pub fn open(dev: Arc<dyn BlockDevice>) -> Result<Self> {
        let mut head = vec![0u8; MIN_BLOCK_SIZE as usize];
        dev.read_exact_at(0, &mut head)?;
        if u32_at(&head, 32)? != NX_MAGIC {
            return Err(corrupt("no APFS container superblock (NXSB) at block 0"));
        }
        let block_size = u32_at(&head, 36)?;
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two()
        {
            return Err(corrupt(format!(
                "invalid container block size {block_size}"
            )));
        }
        let store = Arc::new(Store::new(dev, block_size));
        let block0 = store.read_blocks(0, 1)?;
        check_object(&block0, 0, None, Some(OBJECT_TYPE_NX_SUPERBLOCK))?;
        let sb0 = NxSuperblock::parse(&block0)?;
        if sb0.incompat & NX_INCOMPAT_FUSION != 0 {
            return Err(Error::Unsupported("Fusion container".into()));
        }
        if sb0.desc_blocks & 0x8000_0000 != 0 {
            return Err(Error::Unsupported(
                "non-contiguous checkpoint descriptor area (stored as a B-tree)".into(),
            ));
        }

        let (nx, mappings) = find_checkpoint(&store, &sb0)?;
        let omap = Arc::new(ObjectMap::open(store.clone(), nx.omap_oid)?);
        let mut c = Self {
            store,
            nx,
            mappings,
            omap,
            volumes: Vec::new(),
        };
        c.volumes =
            c.nx.fs_oids
                .iter()
                .filter_map(|&(index, _)| {
                    c.volume_superblock(index)
                        .ok()
                        .map(|sb| summary(index, &sb, &c.store))
                })
                .collect();
        Ok(c)
    }

    /// Transaction id of the checkpoint in use.
    pub fn xid(&self) -> u64 {
        self.nx.xid
    }

    pub fn block_size(&self) -> u32 {
        self.nx.block_size
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.nx.uuid
    }

    /// Container size in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.nx.block_count.saturating_mul(self.store.bs())
    }

    /// Free bytes in the container, from the space manager. Falls back to
    /// the total minus every volume's allocation if the space manager can't
    /// be read.
    pub fn free_bytes(&self) -> u64 {
        match self.spaceman_free_blocks() {
            Ok(free) => free
                .min(self.nx.block_count)
                .saturating_mul(self.store.bs()),
            Err(_) => {
                let used: u64 = self.volumes.iter().map(|v| v.used_bytes).sum();
                self.total_bytes().saturating_sub(used)
            }
        }
    }

    /// Volumes whose superblock could be read.
    pub fn volumes(&self) -> Vec<VolumeSummary> {
        self.volumes.clone()
    }

    /// Open volume `index` (a [`VolumeSummary::index`]) at the current checkpoint.
    pub fn open_volume(&self, index: usize) -> Result<ApfsVolume> {
        let sb = self.volume_superblock(index)?;
        self.check_openable(&sb)?;
        let omap = Arc::new(ObjectMap::open(self.store.clone(), sb.omap_oid)?);
        ApfsVolume::new(
            self.store.clone(),
            sb.clone(),
            &sb,
            omap,
            self.nx.xid,
            self.volume_space(&sb),
            None,
        )
    }

    /// Open encrypted volume `index` with its password (or its personal
    /// recovery key, which unlocks the same way).
    ///
    /// Only software encryption with one volume key (`APFS_FS_ONEKEY`, the
    /// macOS default for external drives) is supported. A password that
    /// opens none of the volume's unlock records fails with an error for
    /// which [`crate::is_wrong_password`] is `true`. An unencrypted volume
    /// opens as with [`Container::open_volume`]; the password is ignored.
    ///
    /// Key derivation runs PBKDF2 with the iteration count stored on disk
    /// (typically a few hundred thousand), so this call takes a noticeable
    /// fraction of a second per unlock record.
    pub fn open_encrypted_volume(&self, index: usize, password: &str) -> Result<ApfsVolume> {
        let sb = self.volume_superblock(index)?;
        let key = if sb.encrypted() {
            Some(Arc::new(self.unlock(&sb, password)?))
        } else {
            None
        };
        let omap = Arc::new(ObjectMap::open(self.store.clone(), sb.omap_oid)?);
        ApfsVolume::new(
            self.store.clone(),
            sb.clone(),
            &sb,
            omap,
            self.nx.xid,
            self.volume_space(&sb),
            key,
        )
    }

    /// The password hint stored for encrypted volume `index`, if it has one
    /// and the keybags can be read.
    pub fn volume_password_hint(&self, index: usize) -> Option<String> {
        let sb = self.volume_superblock(index).ok()?;
        if !sb.encrypted() {
            return None;
        }
        keybag::password_hint(&self.store, &self.locker(), &sb.uuid)
            .ok()
            .flatten()
    }

    fn locker(&self) -> Locker {
        Locker {
            start: self.nx.keylocker.0,
            count: self.nx.keylocker.1,
            container_uuid: self.nx.uuid,
        }
    }

    fn unlock(&self, sb: &ApfsSuperblock, password: &str) -> Result<XtsKey> {
        if sb.fs_flags & APFS_FS_ONEKEY == 0 {
            return Err(Error::Unsupported(
                "volume with per-file encryption keys (hardware encryption)".into(),
            ));
        }
        keybag::unlock(&self.store, &self.locker(), &sb.uuid, password)
    }

    /// Snapshots of volume `index`, oldest first.
    pub fn snapshots(&self, index: usize) -> Result<Vec<SnapshotInfo>> {
        let sb = self.volume_superblock(index)?;
        self.list_snapshots(&sb)
    }

    /// Open volume `index` as it was at snapshot `xid` (read-only).
    pub fn open_volume_at_snapshot(&self, index: usize, xid: u64) -> Result<ApfsVolume> {
        let current = self.volume_superblock(index)?;
        self.check_openable(&current)?;
        let snap = self
            .list_snapshots(&current)?
            .into_iter()
            .find(|s| s.xid == xid)
            .ok_or(Error::NotFound)?;
        let buf = self
            .store
            .read_object(snap.sblock_oid, None, Some(OBJECT_TYPE_FS))?;
        let snap_sb = ApfsSuperblock::parse(&buf)?;
        // The volume's current object map keeps the mappings that snapshots
        // still reference; look them up at the snapshot's transaction.
        let omap = Arc::new(ObjectMap::open(self.store.clone(), current.omap_oid)?);
        ApfsVolume::new(
            self.store.clone(),
            snap_sb,
            &current,
            omap,
            xid,
            self.volume_space(&current),
            None,
        )
    }

    fn check_openable(&self, sb: &ApfsSuperblock) -> Result<()> {
        if sb.encrypted() {
            return Err(Error::Unsupported("encrypted volume".into()));
        }
        Ok(())
    }

    /// `(total, free)` bytes for a volume, honouring a quota if set.
    fn volume_space(&self, sb: &ApfsSuperblock) -> (u64, u64) {
        let free = self.free_bytes();
        if sb.quota_block_count > 0 {
            let total = sb.quota_block_count.saturating_mul(self.store.bs());
            let left = sb
                .quota_block_count
                .saturating_sub(sb.fs_alloc_count)
                .saturating_mul(self.store.bs());
            (total, left.min(free))
        } else {
            (self.total_bytes(), free)
        }
    }

    pub(crate) fn volume_superblock(&self, index: usize) -> Result<ApfsSuperblock> {
        let oid = self
            .nx
            .fs_oids
            .iter()
            .find(|&&(i, _)| i == index)
            .map(|&(_, oid)| oid)
            .ok_or(Error::NotFound)?;
        let val = self.omap.lookup(oid, self.nx.xid)?.ok_or_else(|| {
            corrupt(format!(
                "volume {index} (oid {oid:#x}) missing from the container object map"
            ))
        })?;
        if val.flags & OMAP_VAL_ENCRYPTED != 0 {
            return Err(Error::Unsupported("encrypted volume superblock".into()));
        }
        let buf = self
            .store
            .read_object(val.paddr, Some(oid), Some(OBJECT_TYPE_FS))?;
        ApfsSuperblock::parse(&buf)
    }

    fn list_snapshots(&self, sb: &ApfsSuperblock) -> Result<Vec<SnapshotInfo>> {
        if sb.snap_meta_tree_oid == 0 {
            return Ok(Vec::new());
        }
        let omap = Arc::new(ObjectMap::open(self.store.clone(), sb.omap_oid)?);
        let virt = Resolver::Virtual {
            omap,
            xid: self.nx.xid,
            key: None,
        };
        let root_loc = if sb.snap_meta_tree_type & OBJ_STORAGETYPE_MASK == OBJ_PHYSICAL {
            Resolver::Physical
        } else {
            virt.clone()
        };
        let tree = BTree::open(
            self.store.clone(),
            sb.snap_meta_tree_oid,
            &root_loc,
            Some(virt),
        )?;
        let mut out = Vec::new();
        tree.scan(&|_| Ok(std::cmp::Ordering::Equal), &mut |k, v| {
            let (xid, kind) = jkey(k)?;
            if kind == APFS_TYPE_SNAP_METADATA {
                let name_len = usize::from(u16_at(v, 48)?);
                out.push(SnapshotInfo {
                    xid,
                    name: c_string(slice(v, 50, name_len)?),
                    created: ns_to_time(u64_at(v, 16)?),
                    sblock_oid: u64_at(v, 8)?,
                });
            }
            Ok(true)
        })?;
        Ok(out)
    }

    fn spaceman_free_blocks(&self) -> Result<u64> {
        let m = self
            .mappings
            .iter()
            .find(|m| m.oid == self.nx.spaceman_oid && m.obj_type & 0xffff == OBJECT_TYPE_SPACEMAN)
            .ok_or_else(|| corrupt("space manager not in the checkpoint map"))?;
        let blocks = u64::from(m.size).div_ceil(self.store.bs()).max(1);
        let buf = self.store.read_blocks(m.paddr, blocks)?;
        check_object(&buf, m.paddr, Some(m.oid), Some(OBJECT_TYPE_SPACEMAN))?;
        // sm_dev[SD_MAIN].sm_free_count
        u64_at(&buf, 72)
    }
}

fn summary(index: usize, sb: &ApfsSuperblock, store: &Store) -> VolumeSummary {
    VolumeSummary {
        index,
        name: sb.name.clone(),
        uuid: sb.uuid,
        role: sb.role,
        encrypted: sb.encrypted(),
        case_sensitive: !sb.case_insensitive(),
        sealed: sb.incompat & APFS_INCOMPAT_SEALED_VOLUME != 0,
        used_bytes: sb.fs_alloc_count.saturating_mul(store.bs()),
        snapshot_count: sb.num_snapshots,
    }
}

/// Read budget for checkpoint selection.
struct ReadBudget {
    left: u64,
    exhausted: bool,
}

impl ReadBudget {
    fn charge(&mut self, bytes: u64) -> Result<()> {
        match self.left.checked_sub(bytes) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.exhausted = true;
                Err(corrupt(format!(
                    "checkpoint selection would read more than {} MiB",
                    MAX_CHECKPOINT_READ_BYTES >> 20
                )))
            }
        }
    }
}

/// The checkpoint descriptor area of a container.
struct DescArea<'a> {
    store: &'a Store,
    base: u64,
    blocks: u64,
}

impl DescArea<'_> {
    /// Block `i` of the area, if it can be read and its checksum is valid.
    fn block(&self, i: u64, budget: &mut ReadBudget) -> Result<Option<Vec<u8>>> {
        budget.charge(self.store.bs())?;
        Ok(self
            .base
            .checked_add(i)
            .and_then(|addr| self.store.read_blocks(addr, 1).ok())
            .filter(|b| checksum_ok(b)))
    }
}

/// Scan the checkpoint descriptor area and return the newest superblock
/// whose checkpoint is complete and valid, with its checkpoint mappings.
///
/// Only `(xid, position)` of each superblock candidate is kept during the
/// scan; the candidate and its mapping blocks are read again when it is
/// validated, so memory does not grow with the size of the area.
fn find_checkpoint(
    store: &Arc<Store>,
    sb0: &NxSuperblock,
) -> Result<(NxSuperblock, Vec<CheckpointMapping>)> {
    let n = u64::from(sb0.desc_blocks & 0x7fff_ffff);
    if n == 0 || n.saturating_mul(store.bs()) > MAX_DESC_AREA_BYTES {
        return Err(corrupt(format!(
            "checkpoint descriptor area has {n} blocks"
        )));
    }
    let area = DescArea {
        store,
        base: sb0.desc_base,
        blocks: n,
    };
    let mut budget = ReadBudget {
        left: MAX_CHECKPOINT_READ_BYTES,
        exhausted: false,
    };
    let mut candidates: Vec<(u64, u64)> = Vec::new();
    for i in 0..n {
        if let Some(b) = area.block(i, &mut budget)? {
            let h = ObjHeader::parse(&b)?;
            if h.obj_type() == OBJECT_TYPE_NX_SUPERBLOCK && NxSuperblock::parse(&b).is_ok() {
                candidates.push((h.xid, i));
            }
        }
    }
    candidates.sort_by_key(|&(xid, _)| std::cmp::Reverse(xid));
    let mut last_err = corrupt("no valid checkpoint superblock in the descriptor area");
    for (xid, pos) in candidates {
        let sb = match area.block(pos, &mut budget)? {
            Some(b) => match NxSuperblock::parse(&b) {
                Ok(sb) if sb.xid == xid => sb,
                _ => continue,
            },
            None => continue,
        };
        match validate_checkpoint(store, &area, pos, &sb, sb0.block_size, &mut budget) {
            Ok(maps) => return Ok((sb, maps)),
            Err(e) if budget.exhausted => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn validate_checkpoint(
    store: &Arc<Store>,
    area: &DescArea<'_>,
    pos: u64,
    sb: &NxSuperblock,
    block_size: u32,
    budget: &mut ReadBudget,
) -> Result<Vec<CheckpointMapping>> {
    let n = area.blocks;
    if sb.block_size != block_size {
        return Err(corrupt(
            "checkpoint superblock block size differs from block 0",
        ));
    }
    let len = u64::from(sb.desc_len);
    let start = u64::from(sb.desc_index);
    if len == 0 || len > n || start >= n || (start + len - 1) % n != pos {
        return Err(corrupt(format!(
            "checkpoint xid {} has an inconsistent descriptor range",
            sb.xid
        )));
    }
    let mut maps = Vec::new();
    for j in 0..len - 1 {
        let b = area.block((start + j) % n, budget)?.ok_or_else(|| {
            corrupt(format!(
                "checkpoint xid {} has an unreadable mapping block",
                sb.xid
            ))
        })?;
        let h = ObjHeader::parse(&b)?;
        if h.obj_type() != OBJECT_TYPE_CHECKPOINT_MAP || h.xid != sb.xid {
            return Err(corrupt(format!(
                "checkpoint xid {} has a foreign block in its range",
                sb.xid
            )));
        }
        let flags = u32_at(&b, 32)?;
        let count = u32_at(&b, 36)? as usize;
        if count.saturating_mul(40).saturating_add(40) > b.len() {
            return Err(corrupt("checkpoint map count exceeds its block"));
        }
        for k in 0..count {
            let e = 40 + 40 * k;
            maps.push(CheckpointMapping {
                obj_type: u32_at(&b, e)?,
                size: u32_at(&b, e + 8)?,
                oid: u64_at(&b, e + 24)?,
                paddr: u64_at(&b, e + 32)?,
            });
        }
        if j == len - 2 && flags & CHECKPOINT_MAP_LAST == 0 {
            return Err(corrupt(format!(
                "checkpoint xid {} lacks its last mapping block",
                sb.xid
            )));
        }
    }
    // The container object map must be readable for the checkpoint to be usable.
    budget.charge(store.bs())?;
    store.read_object(sb.omap_oid, Some(sb.omap_oid), None)?;
    Ok(maps)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::object::{seal, OBJ_PHYSICAL};
    use crate::testimg::header;

    const BS: usize = 4096;

    /// Sparse device of `blocks` blocks: zeros except for stored blocks.
    /// Counts the bytes read.
    struct Sparse {
        blocks: u64,
        data: HashMap<u64, Vec<u8>>,
        read: AtomicU64,
    }

    impl BlockDevice for Sparse {
        fn size(&self) -> u64 {
            self.blocks * BS as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            if offset + buf.len() as u64 > self.size() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.read.fetch_add(buf.len() as u64, Ordering::Relaxed);
            for (i, chunk) in buf.chunks_mut(BS).enumerate() {
                let block = offset / BS as u64 + i as u64;
                match self.data.get(&block) {
                    Some(d) => chunk.copy_from_slice(&d[..chunk.len()]),
                    None => chunk.fill(0),
                }
            }
            Ok(())
        }
    }

    /// A container superblock with a descriptor area of `desc_blocks` blocks
    /// at block 1.
    fn nx(xid: u64, desc_blocks: u32, desc_index: u32, desc_len: u32) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        header(&mut b, 1, xid, OBJECT_TYPE_NX_SUPERBLOCK | 0x8000_0000, 0);
        b[32..36].copy_from_slice(b"NXSB");
        b[36..40].copy_from_slice(&(BS as u32).to_le_bytes());
        b[40..48].copy_from_slice(&1_000_000u64.to_le_bytes());
        b[104..108].copy_from_slice(&desc_blocks.to_le_bytes());
        b[112..120].copy_from_slice(&1u64.to_le_bytes());
        b[136..140].copy_from_slice(&desc_index.to_le_bytes());
        b[140..144].copy_from_slice(&desc_len.to_le_bytes());
        b[160..168].copy_from_slice(&5u64.to_le_bytes());
        seal(&mut b);
        b
    }

    /// An empty checkpoint-mapping block (not the last one).
    fn map(xid: u64) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        header(&mut b, 9, xid, OBJECT_TYPE_CHECKPOINT_MAP | OBJ_PHYSICAL, 0);
        seal(&mut b);
        b
    }

    fn open(dev: Sparse) -> (Result<Container>, u64) {
        let dev = Arc::new(dev);
        let r = Container::open(dev.clone());
        (r, dev.read.load(Ordering::Relaxed))
    }

    #[test]
    fn huge_descriptor_area_is_refused_without_scanning_it() {
        let blocks = 70_000;
        let dev = Sparse {
            blocks,
            data: HashMap::from([(0, nx(9, 60_000, 0, 1))]),
            read: AtomicU64::new(0),
        };
        let (r, read) = open(dev);
        assert!(matches!(r, Err(Error::Corrupt(ref m)) if m.contains("60000 blocks")));
        assert!(read <= 4 * BS as u64, "{read} bytes read");
    }

    #[test]
    fn checkpoint_selection_reads_are_bounded() {
        // 1,024 mapping blocks followed by 1,024 superblocks, each claiming a
        // range that starts at block 0 and runs up to itself. Every candidate
        // reads all 1,024 mapping blocks before it meets a foreign block:
        // about 4 GiB of reads without a budget.
        let n: u32 = 2048;
        let m: u32 = 1024;
        let mut data = HashMap::from([(0, nx(9, n, 0, 1))]);
        for i in 0..n {
            let b = if i < m { map(9) } else { nx(9, n, 0, i + 1) };
            data.insert(1 + u64::from(i), b);
        }
        let dev = Sparse {
            blocks: 4096,
            data,
            read: AtomicU64::new(0),
        };
        let (r, read) = open(dev);
        assert!(
            matches!(r, Err(Error::Corrupt(ref m)) if m.contains("more than 64 MiB")),
            "{r:?}"
        );
        assert!(
            read <= MAX_CHECKPOINT_READ_BYTES + 4 * BS as u64,
            "{read} bytes read"
        );
    }
}
