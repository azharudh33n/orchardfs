//! Object maps: virtual object id + transaction id -> physical address.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use orchardfs_vfs::Result;

use crate::btree::{BTree, Resolver};
use crate::bytes::{corrupt, u32_at, u64_at};
use crate::object::{Store, OBJECT_TYPE_OMAP, OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK};

pub(crate) const OMAP_VAL_DELETED: u32 = 0x0000_0001;
pub(crate) const OMAP_VAL_ENCRYPTED: u32 = 0x0000_0004;

const CACHE_LIMIT: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OmapVal {
    pub flags: u32,
    pub size: u32,
    pub paddr: u64,
}

/// An open object map (`omap_phys_t` and its B-tree).
pub(crate) struct ObjectMap {
    tree: BTree,
    cache: Mutex<HashMap<(u64, u64), Option<OmapVal>>>,
}

impl ObjectMap {
    /// Open the object map whose `omap_phys_t` lives at physical block `paddr`.
    pub fn open(store: Arc<Store>, paddr: u64) -> Result<Self> {
        let buf = store.read_object(paddr, Some(paddr), Some(OBJECT_TYPE_OMAP))?;
        let tree_type = u32_at(&buf, 40)?;
        let tree_oid = u64_at(&buf, 48)?;
        if tree_type & OBJ_STORAGETYPE_MASK != OBJ_PHYSICAL {
            return Err(corrupt(format!(
                "object map tree type {tree_type:#x} is not physical"
            )));
        }
        let tree = BTree::open(store, tree_oid, &Resolver::Physical, None)?;
        Ok(Self {
            tree,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Newest mapping of `oid` whose transaction id is `<= xid`.
    /// Returns `None` when absent or when the newest mapping is a deletion.
    pub fn lookup(&self, oid: u64, xid: u64) -> Result<Option<OmapVal>> {
        if let Some(hit) = self
            .cache
            .lock()
            .ok()
            .and_then(|c| c.get(&(oid, xid)).copied())
        {
            return Ok(hit);
        }
        let found = self.lookup_uncached(oid, xid)?;
        if let Ok(mut c) = self.cache.lock() {
            if c.len() >= CACHE_LIMIT {
                c.clear();
            }
            c.insert((oid, xid), found);
        }
        Ok(found)
    }

    fn lookup_uncached(&self, oid: u64, xid: u64) -> Result<Option<OmapVal>> {
        let mut best: Option<(u64, OmapVal)> = None;
        self.tree.scan(
            &|k| {
                let (k_oid, k_xid) = (u64_at(k, 0)?, u64_at(k, 8)?);
                Ok(match k_oid.cmp(&oid) {
                    Ordering::Equal if k_xid > xid => Ordering::Greater,
                    other => other,
                })
            },
            &mut |k, v| {
                let k_xid = u64_at(k, 8)?;
                let val = OmapVal {
                    flags: u32_at(v, 0)?,
                    size: u32_at(v, 4)?,
                    paddr: u64_at(v, 8)?,
                };
                if best.is_none_or(|(x, _)| k_xid >= x) {
                    best = Some((k_xid, val));
                }
                Ok(true)
            },
        )?;
        Ok(best
            .map(|(_, v)| v)
            .filter(|v| v.flags & OMAP_VAL_DELETED == 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testimg::{omap_entry, put_omap, MemDev};

    #[test]
    fn picks_latest_version_not_after_xid() {
        let dev = MemDev::new(4096, 16);
        let entries = vec![
            omap_entry(100, 3, 0, 50),
            omap_entry(100, 5, 0, 51),
            omap_entry(100, 9, 0, 52),
            omap_entry(101, 2, 0, 60),
            omap_entry(102, 4, OMAP_VAL_DELETED, 0),
            omap_entry(102, 1, 0, 70),
        ];
        put_omap(&dev, 2, 3, entries);
        let store = Arc::new(Store::new(Arc::new(dev), 4096));
        let om = ObjectMap::open(store, 2).unwrap();
        let at = |oid, xid| om.lookup(oid, xid).unwrap().map(|v| v.paddr);
        assert_eq!(at(100, 2), None);
        assert_eq!(at(100, 3), Some(50));
        assert_eq!(at(100, 4), Some(50));
        assert_eq!(at(100, 8), Some(51));
        assert_eq!(at(100, 9), Some(52));
        assert_eq!(at(100, u64::MAX), Some(52));
        assert_eq!(at(101, 9), Some(60));
        assert_eq!(at(99, 9), None);
        assert_eq!(at(102, 3), Some(70));
        assert_eq!(at(102, 4), None);
    }
}
