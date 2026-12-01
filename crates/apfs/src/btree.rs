//! Generic read-only APFS B-tree reader.
//!
//! Nodes are parsed lazily: [`Node::entry`] returns borrowed key/value slices
//! after bounds checks. [`BTree::scan`] walks every record inside a key range
//! described by a monotonic position function, so callers never need the
//! full key order of a tree, only a prefix of it.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::Arc;

use orchardfs_vfs::{Error, Result};

use crate::bytes::{corrupt, slice, u16_at, u32_at, u64_at};
use crate::crypto::{block_unit, XtsKey};
use crate::object::{
    check_object, Store, OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE, OBJ_HEADER_SIZE,
};
use crate::omap::{ObjectMap, OMAP_VAL_ENCRYPTED};

pub(crate) const BTNODE_ROOT: u16 = 0x0001;
pub(crate) const BTNODE_LEAF: u16 = 0x0002;
pub(crate) const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub(crate) const BTNODE_NOHEADER: u16 = 0x0010;

pub(crate) const BTREE_EPHEMERAL: u32 = 0x0008;
pub(crate) const BTREE_PHYSICAL: u32 = 0x0010;

const BTOFF_INVALID: u16 = 0xffff;
/// `btree_node_phys_t` header size; `btn_data` starts here.
pub(crate) const NODE_HEADER_SIZE: usize = 56;
/// `btree_info_t` size, stored at the end of a root node.
pub(crate) const BTREE_INFO_SIZE: usize = 40;
/// Deepest tree we accept. Real trees are far shallower.
const MAX_LEVEL: u16 = 24;

/// Fixed information about a tree, from the root node's footer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TreeInfo {
    pub flags: u32,
    pub node_size: u32,
    pub key_size: u32,
    pub val_size: u32,
}

/// One parsed B-tree node.
#[derive(Debug)]
pub(crate) struct Node {
    data: Vec<u8>,
    pub flags: u16,
    pub level: u16,
    pub nkeys: u32,
    toc_start: usize,
    key_start: usize,
    val_end: usize,
}

impl Node {
    /// Parse the node header and work out the area boundaries.
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        let flags = u16_at(&data, 32)?;
        let level = u16_at(&data, 34)?;
        let nkeys = u32_at(&data, 36)?;
        let toc_off = usize::from(u16_at(&data, 40)?);
        let toc_len = usize::from(u16_at(&data, 42)?);
        let toc_start = NODE_HEADER_SIZE + toc_off;
        let key_start = toc_start + toc_len;
        let val_end = if flags & BTNODE_ROOT != 0 {
            data.len().checked_sub(BTREE_INFO_SIZE)
        } else {
            Some(data.len())
        }
        .ok_or_else(|| corrupt("B-tree node too small"))?;
        if key_start > val_end {
            return Err(corrupt("B-tree table of contents overlaps the value area"));
        }
        if level > MAX_LEVEL {
            return Err(corrupt(format!("B-tree node level {level} is too deep")));
        }
        let entry_size = if flags & BTNODE_FIXED_KV_SIZE != 0 {
            4
        } else {
            8
        };
        if (nkeys as usize)
            .checked_mul(entry_size)
            .is_none_or(|n| n > toc_len)
        {
            return Err(corrupt(format!(
                "B-tree node has {nkeys} keys but a {toc_len}-byte table of contents"
            )));
        }
        Ok(Self {
            data,
            flags,
            level,
            nkeys,
            toc_start,
            key_start,
            val_end,
        })
    }

    pub fn is_root(&self) -> bool {
        self.flags & BTNODE_ROOT != 0
    }

    pub fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }

    fn is_fixed(&self) -> bool {
        self.flags & BTNODE_FIXED_KV_SIZE != 0
    }

    /// Read the `btree_info_t` footer of a root node.
    pub fn tree_info(&self) -> Result<TreeInfo> {
        if !self.is_root() {
            return Err(corrupt("B-tree root node lacks the root flag"));
        }
        let f = self.val_end;
        Ok(TreeInfo {
            flags: u32_at(&self.data, f)?,
            node_size: u32_at(&self.data, f + 4)?,
            key_size: u32_at(&self.data, f + 8)?,
            val_size: u32_at(&self.data, f + 12)?,
        })
    }

    /// Key and value of entry `i`. The value is `None` for a ghost entry.
    pub fn entry(&self, i: u32, info: &TreeInfo) -> Result<(&[u8], Option<&[u8]>)> {
        if i >= self.nkeys {
            return Err(corrupt(format!(
                "B-tree entry {i} past the {} keys of the node",
                self.nkeys
            )));
        }
        let i = i as usize;
        let (k_off, k_len, v_off, v_len) = if self.is_fixed() {
            let e = self.toc_start + i * 4;
            let k_len = info.key_size as usize;
            let v_len = if self.is_leaf() {
                info.val_size as usize
            } else {
                8
            };
            if k_len == 0 {
                return Err(corrupt(
                    "fixed-size B-tree node in a tree with variable-size keys",
                ));
            }
            (
                u16_at(&self.data, e)?,
                k_len,
                u16_at(&self.data, e + 2)?,
                v_len,
            )
        } else {
            let e = self.toc_start + i * 8;
            (
                u16_at(&self.data, e)?,
                usize::from(u16_at(&self.data, e + 2)?),
                u16_at(&self.data, e + 4)?,
                usize::from(u16_at(&self.data, e + 6)?),
            )
        };
        let k_start = self.key_start + usize::from(k_off);
        if k_start
            .checked_add(k_len)
            .is_none_or(|end| end > self.val_end)
        {
            return Err(corrupt(format!("B-tree key {i} outside the key area")));
        }
        let key = slice(&self.data, k_start, k_len)?;
        if v_off == BTOFF_INVALID {
            return Ok((key, None));
        }
        let v_start = self
            .val_end
            .checked_sub(usize::from(v_off))
            .filter(|&s| s >= self.key_start && s + v_len <= self.val_end)
            .ok_or_else(|| corrupt(format!("B-tree value {i} outside the value area")))?;
        Ok((key, Some(slice(&self.data, v_start, v_len)?)))
    }
}

/// Places a key relative to a scanned range (see [`BTree::scan`]).
pub(crate) type Pos<'a> = dyn Fn(&[u8]) -> Result<Ordering> + 'a;
/// Receives each record in range; returns `false` to stop the scan.
pub(crate) type Visit<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;

/// How a tree's root and child pointers are resolved.
#[derive(Clone)]
pub(crate) enum Resolver {
    /// Object ids are physical block addresses.
    Physical,
    /// Object ids are virtual and resolved through an object map at `xid`.
    /// Objects the map flags as encrypted are decrypted with `key`.
    Virtual {
        omap: Arc<ObjectMap>,
        xid: u64,
        key: Option<Arc<XtsKey>>,
    },
}

impl Resolver {
    /// Physical address of `oid`, and the key to decrypt it with when the
    /// object is encrypted.
    fn locate(&self, oid: u64) -> Result<(u64, Option<&XtsKey>)> {
        match self {
            Resolver::Physical => Ok((oid, None)),
            Resolver::Virtual { omap, xid, key } => {
                let val = omap.lookup(oid, *xid)?.ok_or_else(|| {
                    corrupt(format!(
                        "virtual object {oid:#x} missing from the object map"
                    ))
                })?;
                if val.flags & OMAP_VAL_ENCRYPTED == 0 {
                    return Ok((val.paddr, None));
                }
                match key {
                    Some(k) => Ok((val.paddr, Some(k.as_ref()))),
                    None => Err(Error::Unsupported("encrypted volume".into())),
                }
            }
        }
    }
}

/// An open B-tree.
pub(crate) struct BTree {
    store: Arc<Store>,
    root: Arc<Node>,
    info: TreeInfo,
    children: Resolver,
}

impl BTree {
    /// Open the tree whose root object is `root_oid`, located with `root_loc`.
    /// `omap` resolves virtual child pointers when the tree uses them.
    pub fn open(
        store: Arc<Store>,
        root_oid: u64,
        root_loc: &Resolver,
        omap: Option<Resolver>,
    ) -> Result<Self> {
        let root = load_node(&store, root_loc, root_oid)?;
        let info = root.tree_info()?;
        if info.node_size != store.block_size {
            return Err(Error::Unsupported(format!(
                "B-tree node size {} differs from the block size {}",
                info.node_size, store.block_size
            )));
        }
        let children = if info.flags & BTREE_PHYSICAL != 0 {
            Resolver::Physical
        } else if info.flags & BTREE_EPHEMERAL != 0 {
            return Err(Error::Unsupported(
                "B-tree with ephemeral child nodes".into(),
            ));
        } else {
            match omap {
                Some(r @ Resolver::Virtual { .. }) => r,
                _ => return Err(corrupt("virtual B-tree without an object map")),
            }
        };
        Ok(Self {
            store,
            root,
            info,
            children,
        })
    }

    /// Visit every leaf record whose key `pos` reports as `Equal`.
    ///
    /// `pos(key)` places a key relative to the wanted range: `Less` before
    /// it, `Equal` inside it, `Greater` after it. It must be monotonic in the
    /// tree's key order. `visit` returns `false` to stop early.
    pub fn scan(&self, pos: &Pos<'_>, visit: &mut Visit<'_>) -> Result<()> {
        let mut seen = HashSet::new();
        self.scan_node(&self.root, pos, visit, &mut seen)
            .map(|_| ())
    }

    /// Returns `Ok(false)` once the scan should stop.
    fn scan_node(
        &self,
        node: &Node,
        pos: &Pos<'_>,
        visit: &mut Visit<'_>,
        seen: &mut HashSet<u64>,
    ) -> Result<bool> {
        let leaf = node.is_leaf();
        if leaf != (node.level == 0) {
            return Err(corrupt("B-tree leaf flag and level disagree"));
        }
        let n = node.nkeys;
        if leaf {
            for i in 0..n {
                let (k, v) = node.entry(i, &self.info)?;
                match pos(k)? {
                    Ordering::Less => {}
                    Ordering::Greater => return Ok(false),
                    Ordering::Equal => {
                        if let Some(v) = v {
                            if !visit(k, v)? {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
            return Ok(true);
        }
        let mut next_pos = match n {
            0 => return Ok(true),
            _ => pos(node.entry(0, &self.info)?.0)?,
        };
        for i in 0..n {
            let this_pos = next_pos;
            if this_pos == Ordering::Greater {
                return Ok(false);
            }
            if i + 1 < n {
                next_pos = pos(node.entry(i + 1, &self.info)?.0)?;
                // Child i holds keys below key i+1; if that key is still
                // before the range, the whole child is too.
                if next_pos == Ordering::Less {
                    continue;
                }
            }
            let (_, v) = node.entry(i, &self.info)?;
            let v = v.ok_or_else(|| corrupt("B-tree index entry without a child pointer"))?;
            let child_oid = u64_at(v, 0)?;
            // In a valid tree every node has one parent; a repeat means a
            // shared or looping child pointer.
            if !seen.insert(child_oid) {
                return Err(corrupt(format!(
                    "B-tree child {child_oid:#x} is referenced twice"
                )));
            }
            let child = load_node(&self.store, &self.children, child_oid)?;
            if child.is_root() || child.level + 1 != node.level {
                return Err(corrupt(format!(
                    "B-tree child {child_oid:#x} has level {} under a level {} node",
                    child.level, node.level
                )));
            }
            if !self.scan_node(&child, pos, visit, seen)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Read, verify and parse one node, using the shared cache.
fn load_node(store: &Store, loc: &Resolver, oid: u64) -> Result<Arc<Node>> {
    let (paddr, key) = loc.locate(oid)?;
    if let Some(n) = store.cached_node((paddr, oid)) {
        return Ok(n);
    }
    let mut buf = store.read_blocks(paddr, 1)?;
    if let Some(key) = key {
        key.decrypt(&mut buf, block_unit(paddr, store.bs()))?;
    }
    let flags = u16_at(&buf, 32)?;
    let no_header =
        flags & BTNODE_NOHEADER != 0 && buf.iter().take(OBJ_HEADER_SIZE).all(|&b| b == 0);
    if !no_header {
        let h = check_object(&buf, paddr, Some(oid), None)?;
        if h.obj_type() != OBJECT_TYPE_BTREE && h.obj_type() != OBJECT_TYPE_BTREE_NODE {
            return Err(corrupt(format!(
                "object at block {paddr:#x} is not a B-tree node"
            )));
        }
    }
    let node = Arc::new(Node::parse(buf)?);
    store.cache_node((paddr, oid), node.clone());
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testimg::{build_node, MemDev, NodeSpec};

    fn info(fixed: bool) -> TreeInfo {
        TreeInfo {
            flags: BTREE_PHYSICAL,
            node_size: 4096,
            key_size: if fixed { 16 } else { 0 },
            val_size: if fixed { 16 } else { 0 },
        }
    }

    #[test]
    fn parses_variable_leaf() {
        let entries = vec![
            (b"key-a".to_vec(), Some(b"val-1".to_vec())),
            (b"kb".to_vec(), None),
            (b"key-c".to_vec(), Some(vec![9; 20])),
        ];
        let raw = build_node(&NodeSpec {
            oid: 5,
            root: true,
            leaf: true,
            entries: &entries,
            ..NodeSpec::default()
        });
        let node = Node::parse(raw).unwrap();
        let ti = node.tree_info().unwrap();
        assert_eq!(ti.node_size, 4096);
        assert_eq!(node.nkeys, 3);
        assert_eq!(
            node.entry(0, &ti).unwrap(),
            (&b"key-a"[..], Some(&b"val-1"[..]))
        );
        assert_eq!(node.entry(1, &ti).unwrap(), (&b"kb"[..], None));
        assert_eq!(node.entry(2, &ti).unwrap().1.unwrap(), &[9u8; 20][..]);
    }

    #[test]
    fn parses_fixed_leaf() {
        let entries: Vec<_> = (0..4u64)
            .map(|i| {
                (
                    [i.to_le_bytes(), 7u64.to_le_bytes()].concat(),
                    Some([1u64.to_le_bytes(), (100 + i).to_le_bytes()].concat()),
                )
            })
            .collect();
        let raw = build_node(&NodeSpec {
            oid: 5,
            root: true,
            leaf: true,
            fixed: Some((16, 16)),
            entries: &entries,
            ..NodeSpec::default()
        });
        let node = Node::parse(raw).unwrap();
        let ti = node.tree_info().unwrap();
        assert_eq!(ti.key_size, 16);
        let (k, v) = node.entry(3, &ti).unwrap();
        assert_eq!(u64_at(k, 0).unwrap(), 3);
        assert_eq!(u64_at(v.unwrap(), 8).unwrap(), 103);
        // A fixed node in a tree that claims variable-size keys is corrupt.
        assert!(node.entry(3, &info(false)).is_err());
        assert!(node.entry(4, &info(true)).is_err());
    }

    #[test]
    fn rejects_bad_offsets() {
        let entries = vec![(b"key".to_vec(), Some(b"val".to_vec()))];
        let mut raw = build_node(&NodeSpec {
            oid: 5,
            root: true,
            leaf: true,
            entries: &entries,
            ..NodeSpec::default()
        });
        // Point the key past the end of the node.
        raw[56..58].copy_from_slice(&0xfff0u16.to_le_bytes());
        let node = Node::parse(raw.clone()).unwrap();
        assert!(node.entry(0, &info(false)).is_err());
        // Claim more keys than the table of contents holds.
        raw[36..40].copy_from_slice(&1000u32.to_le_bytes());
        assert!(Node::parse(raw).is_err());
        assert!(Node::parse(vec![0u8; 10]).is_err());
    }

    #[test]
    fn scans_two_level_physical_tree() {
        let dev = MemDev::new(4096, 16);
        let key = |n: u64| n.to_be_bytes().to_vec();
        let leaf = |range: std::ops::Range<u64>| -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
            range.map(|n| (key(n), Some(vec![n as u8]))).collect()
        };
        let l1 = leaf(0..10);
        let l2 = leaf(10..20);
        dev.put(
            3,
            build_node(&NodeSpec {
                oid: 3,
                leaf: true,
                physical: true,
                entries: &l1,
                ..NodeSpec::default()
            }),
        );
        dev.put(
            4,
            build_node(&NodeSpec {
                oid: 4,
                leaf: true,
                physical: true,
                entries: &l2,
                ..NodeSpec::default()
            }),
        );
        let idx = vec![
            (key(0), Some(3u64.to_le_bytes().to_vec())),
            (key(10), Some(4u64.to_le_bytes().to_vec())),
        ];
        dev.put(
            2,
            build_node(&NodeSpec {
                oid: 2,
                root: true,
                level: 1,
                physical: true,
                entries: &idx,
                ..NodeSpec::default()
            }),
        );
        let store = Arc::new(Store::new(Arc::new(dev), 4096));
        let tree = BTree::open(store, 2, &Resolver::Physical, None).unwrap();
        let collect = |lo: u64, hi: u64| {
            let mut out = vec![];
            tree.scan(
                &|k| {
                    let n = u64::from_be_bytes(k.try_into().unwrap());
                    Ok(if n < lo {
                        Ordering::Less
                    } else if n > hi {
                        Ordering::Greater
                    } else {
                        Ordering::Equal
                    })
                },
                &mut |_, v| {
                    out.push(v[0]);
                    Ok(true)
                },
            )
            .unwrap();
            out
        };
        assert_eq!(collect(8, 12), vec![8, 9, 10, 11, 12]);
        assert_eq!(collect(10, 10), vec![10]);
        assert_eq!(collect(0, 100).len(), 20);
        assert!(collect(30, 40).is_empty());
    }

    #[test]
    fn detects_level_cycle() {
        let dev = MemDev::new(4096, 8);
        // Root (level 1) pointing at itself.
        let idx = vec![(vec![0u8; 8], Some(2u64.to_le_bytes().to_vec()))];
        dev.put(
            2,
            build_node(&NodeSpec {
                oid: 2,
                root: true,
                level: 1,
                physical: true,
                entries: &idx,
                ..NodeSpec::default()
            }),
        );
        let store = Arc::new(Store::new(Arc::new(dev), 4096));
        let tree = BTree::open(store, 2, &Resolver::Physical, None).unwrap();
        let r = tree.scan(&|_| Ok(Ordering::Equal), &mut |_, _| Ok(true));
        assert!(matches!(r, Err(Error::Corrupt(_))));
    }

    #[test]
    fn detects_shared_child() {
        let dev = MemDev::new(4096, 8);
        let leaf = vec![(vec![0u8; 8], Some(vec![1u8]))];
        dev.put(
            3,
            build_node(&NodeSpec {
                oid: 3,
                leaf: true,
                physical: true,
                entries: &leaf,
                ..NodeSpec::default()
            }),
        );
        let idx = vec![
            (vec![0u8; 8], Some(3u64.to_le_bytes().to_vec())),
            (vec![1u8; 8], Some(3u64.to_le_bytes().to_vec())),
        ];
        dev.put(
            2,
            build_node(&NodeSpec {
                oid: 2,
                root: true,
                level: 1,
                physical: true,
                entries: &idx,
                ..NodeSpec::default()
            }),
        );
        let store = Arc::new(Store::new(Arc::new(dev), 4096));
        let tree = BTree::open(store, 2, &Resolver::Physical, None).unwrap();
        let r = tree.scan(&|_| Ok(Ordering::Equal), &mut |_, _| Ok(true));
        assert!(matches!(r, Err(Error::Corrupt(_))));
    }
}
