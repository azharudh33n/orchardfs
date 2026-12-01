//! Object headers, Fletcher-64 checksums and block access.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use orchardfs_vfs::{BlockDevice, Result};

use crate::btree::Node;
use crate::bytes::{corrupt, u32_at, u64_at};

pub(crate) const OBJECT_TYPE_MASK: u32 = 0x0000_ffff;
pub(crate) const OBJ_STORAGETYPE_MASK: u32 = 0xc000_0000;
pub(crate) const OBJ_PHYSICAL: u32 = 0x4000_0000;

pub(crate) const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x01;
pub(crate) const OBJECT_TYPE_BTREE: u32 = 0x02;
pub(crate) const OBJECT_TYPE_BTREE_NODE: u32 = 0x03;
pub(crate) const OBJECT_TYPE_SPACEMAN: u32 = 0x05;
pub(crate) const OBJECT_TYPE_OMAP: u32 = 0x0b;
pub(crate) const OBJECT_TYPE_CHECKPOINT_MAP: u32 = 0x0c;
pub(crate) const OBJECT_TYPE_FS: u32 = 0x0d;

/// Size of `obj_phys_t`.
pub(crate) const OBJ_HEADER_SIZE: usize = 32;

/// Largest object we read in one piece (spaceman and checkpoint maps can
/// span several blocks). Guards against absurd sizes from corrupt mappings.
const MAX_OBJECT_BYTES: u64 = 4 << 20;

/// Nodes kept in the shared cache before it is cleared.
const NODE_CACHE_LIMIT: usize = 2048;

/// APFS Fletcher-64 over `data` (the object without its 8-byte checksum
/// field), using 32-bit little-endian words modulo 2^32 - 1.
pub(crate) fn fletcher64(data: &[u8]) -> u64 {
    const M: u64 = 0xffff_ffff;
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for w in data.chunks_exact(4) {
        let word = u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
        sum1 = (sum1 + word) % M;
        sum2 = (sum2 + sum1) % M;
    }
    let ck_low = M - ((sum1 + sum2) % M);
    let ck_high = M - ((sum1 + ck_low) % M);
    (ck_high << 32) | ck_low
}

/// True when the stored checksum of `obj` matches its contents.
pub(crate) fn checksum_ok(obj: &[u8]) -> bool {
    match (obj.get(..8), obj.get(8..)) {
        (Some(stored), Some(rest)) if obj.len() >= OBJ_HEADER_SIZE => {
            let mut s = [0u8; 8];
            s.copy_from_slice(stored);
            u64::from_le_bytes(s) == fletcher64(rest)
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ObjHeader {
    pub oid: u64,
    pub xid: u64,
    pub type_and_flags: u32,
}

impl ObjHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            oid: u64_at(b, 8)?,
            xid: u64_at(b, 16)?,
            type_and_flags: u32_at(b, 24)?,
        })
    }

    pub fn obj_type(&self) -> u32 {
        self.type_and_flags & OBJECT_TYPE_MASK
    }
}

/// Shared read access to the container's blocks plus a small node cache.
pub(crate) struct Store {
    dev: Arc<dyn BlockDevice>,
    pub block_size: u32,
    /// Number of whole blocks that the device really holds.
    pub blocks_on_device: u64,
    /// Verified nodes keyed by `(physical address, expected object id)`.
    nodes: Mutex<HashMap<(u64, u64), Arc<Node>>>,
}

impl Store {
    pub fn new(dev: Arc<dyn BlockDevice>, block_size: u32) -> Self {
        let blocks_on_device = dev.size() / u64::from(block_size);
        Self {
            dev,
            block_size,
            blocks_on_device,
            nodes: Mutex::new(HashMap::new()),
        }
    }

    pub fn bs(&self) -> u64 {
        u64::from(self.block_size)
    }

    /// Read raw bytes at a byte offset inside the container.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset.checked_add(buf.len() as u64);
        if end.is_none_or(|e| e > self.dev.size()) {
            return Err(corrupt(format!(
                "read of {} bytes at {offset:#x} outside the container",
                buf.len()
            )));
        }
        self.dev.read_exact_at(offset, buf)?;
        Ok(())
    }

    /// Read `count` blocks starting at physical block `paddr`.
    pub fn read_blocks(&self, paddr: u64, count: u64) -> Result<Vec<u8>> {
        let len = count
            .checked_mul(self.bs())
            .filter(|&l| l <= MAX_OBJECT_BYTES)
            .ok_or_else(|| corrupt(format!("object of {count} blocks is too large")))?;
        if paddr
            .checked_add(count)
            .is_none_or(|end| end > self.blocks_on_device)
        {
            return Err(corrupt(format!(
                "block {paddr:#x} (+{count}) outside the container"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        self.read_at(paddr * self.bs(), &mut buf)?;
        Ok(buf)
    }

    /// Read a one-block object, verify its checksum, and optionally its
    /// object id and type.
    pub fn read_object(
        &self,
        paddr: u64,
        oid: Option<u64>,
        obj_type: Option<u32>,
    ) -> Result<Vec<u8>> {
        let buf = self.read_blocks(paddr, 1)?;
        check_object(&buf, paddr, oid, obj_type)?;
        Ok(buf)
    }

    pub fn cached_node(&self, key: (u64, u64)) -> Option<Arc<Node>> {
        self.nodes.lock().ok().and_then(|m| m.get(&key).cloned())
    }

    pub fn cache_node(&self, key: (u64, u64), node: Arc<Node>) {
        if let Ok(mut m) = self.nodes.lock() {
            if m.len() >= NODE_CACHE_LIMIT {
                m.clear();
            }
            m.insert(key, node);
        }
    }
}

/// Validate checksum and (optionally) the header's oid and type.
pub(crate) fn check_object(
    buf: &[u8],
    paddr: u64,
    oid: Option<u64>,
    obj_type: Option<u32>,
) -> Result<ObjHeader> {
    if !checksum_ok(buf) {
        return Err(corrupt(format!(
            "bad checksum on object at block {paddr:#x}"
        )));
    }
    let h = ObjHeader::parse(buf)?;
    if let Some(oid) = oid {
        if h.oid != oid {
            return Err(corrupt(format!(
                "object at block {paddr:#x} has oid {:#x}, expected {oid:#x}",
                h.oid
            )));
        }
    }
    if let Some(t) = obj_type {
        if h.obj_type() != t {
            return Err(corrupt(format!(
                "object at block {paddr:#x} has type {:#x}, expected {t:#x}",
                h.obj_type()
            )));
        }
    }
    Ok(h)
}

/// Compute and store the checksum of an object (used by tests to build images).
#[cfg(test)]
pub(crate) fn seal(obj: &mut [u8]) {
    let ck = fletcher64(&obj[8..]);
    obj[..8].copy_from_slice(&ck.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher64_hand_vector() {
        // Words after the checksum field: 1, 2.
        // sum1 = 3, sum2 = 4; low = M - 7; high = M - ((3 + low) mod M) = 4.
        let mut obj = [0u8; 16];
        obj[8..12].copy_from_slice(&1u32.to_le_bytes());
        obj[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(fletcher64(&obj[8..]), (4u64 << 32) | 0xffff_fff8);
        assert!(!checksum_ok(&obj));
    }

    #[test]
    fn fletcher64_check_words_zero_the_sums() {
        // Defining property of Fletcher check words: appending them to the
        // data makes both running sums 0 modulo 2^32 - 1.
        let data: Vec<u8> = (0..4088u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let ck = fletcher64(&data);
        const M: u64 = 0xffff_ffff;
        let (mut s1, mut s2) = (0u64, 0u64);
        let words = data
            .chunks_exact(4)
            .map(|w| u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
            .chain([ck & M, ck >> 32]);
        for w in words {
            s1 = (s1 + w) % M;
            s2 = (s2 + s1) % M;
        }
        assert_eq!((s1, s2), (0, 0));
    }

    #[test]
    fn seal_then_verify() {
        let mut obj = vec![0u8; 4096];
        obj[8] = 7;
        obj[100] = 0xaa;
        seal(&mut obj);
        assert!(checksum_ok(&obj));
        obj[200] ^= 1;
        assert!(!checksum_ok(&obj));
        assert!(!checksum_ok(&[0u8; 4096]));
    }
}
