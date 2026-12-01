//! Generic HFS+ B-tree reader (TN1150 "B-Trees"): header node, index and
//! leaf nodes, record offsets. Used for the catalog, extents overflow and
//! attributes files.
//!
//! Every node is validated before use: kind, record count, record offsets.
//! Descent is bounded by node heights and a depth cap; leaf chains are
//! bounded by the node count, so a cycle becomes `Error::Corrupt`.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use orchardfs_vfs::{BlockDevice, Result};

use crate::bytes::{be_u16, be_u32, corrupt, slice, u8_at};
use crate::fork::Fork;
use crate::lru::Lru;

pub const KIND_LEAF: i8 = -1;
pub const KIND_INDEX: i8 = 0;
pub const KIND_HEADER: i8 = 1;
const ATTR_BIG_KEYS: u32 = 2;
const ATTR_VARIABLE_INDEX_KEYS: u32 = 4;
const DESCRIPTOR_LEN: usize = 14;
const MAX_DEPTH: usize = 16;
const CACHE_NODES: usize = 128;

/// One validated node.
pub struct Node {
    pub flink: u32,
    pub kind: i8,
    pub height: u8,
    data: Vec<u8>,
    /// Record start offsets plus the free-space offset (len = records + 1).
    offsets: Vec<usize>,
}

impl Node {
    fn parse(num: u32, data: Vec<u8>) -> Result<Self> {
        let size = data.len();
        let flink = be_u32(&data, 0)?;
        let kind = u8_at(&data, 8)? as i8;
        let height = u8_at(&data, 9)?;
        let records = usize::from(be_u16(&data, 10)?);
        let table_len = 2 * (records + 1);
        if DESCRIPTOR_LEN + table_len > size {
            return Err(corrupt(format!("node {num}: {records} records do not fit")));
        }
        let mut offsets = Vec::with_capacity(records + 1);
        let mut prev = DESCRIPTOR_LEN;
        for i in 0..=records {
            let off = usize::from(be_u16(&data, size - 2 * (i + 1))?);
            if off < prev || off > size - table_len {
                return Err(corrupt(format!("node {num}: bad record offset {off}")));
            }
            offsets.push(off);
            prev = off;
        }
        Ok(Self {
            flink,
            kind,
            height,
            data,
            offsets,
        })
    }

    pub fn len(&self) -> usize {
        self.offsets.len() - 1
    }

    fn record(&self, i: usize) -> Result<&[u8]> {
        match (self.offsets.get(i), self.offsets.get(i + 1)) {
            (Some(&a), Some(&b)) => self.data.get(a..b).ok_or_else(|| corrupt("bad record")),
            _ => Err(corrupt("record index out of range")),
        }
    }
}

/// Callback for [`BTree::scan`]: record key and data; return false to stop.
pub type RecordFn<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;

/// Position of a leaf record.
pub struct Cursor {
    node: Arc<Node>,
    num: u32,
    index: usize,
}

pub struct BTree {
    name: &'static str,
    dev: Arc<dyn BlockDevice>,
    fork: Fork,
    pub node_size: u32,
    pub root: u32,
    pub depth: u16,
    pub leaf_records: u32,
    pub total_nodes: u32,
    max_key_len: u16,
    attributes: u32,
    pub key_compare_type: u8,
    cache: Mutex<Lru<u32, Arc<Node>>>,
}

impl BTree {
    pub fn open(name: &'static str, dev: Arc<dyn BlockDevice>, fork: Fork) -> Result<Self> {
        let mut first = [0u8; 512];
        fork.read_exact_at(&*dev, 0, &mut first)
            .map_err(|e| corrupt(format!("{name} B-tree header unreadable: {e}")))?;
        let node_size = u32::from(be_u16(&first, DESCRIPTOR_LEN + 18)?);
        if !node_size.is_power_of_two() || !(512..=32768).contains(&node_size) {
            return Err(corrupt(format!("{name} B-tree node size {node_size}")));
        }
        let mut tree = Self {
            name,
            dev,
            fork,
            node_size,
            root: 0,
            depth: 0,
            leaf_records: 0,
            total_nodes: 1,
            max_key_len: 0,
            attributes: ATTR_BIG_KEYS,
            key_compare_type: 0,
            cache: Mutex::new(Lru::new(CACHE_NODES)),
        };
        let header = tree.node(0)?;
        if header.kind != KIND_HEADER {
            return Err(corrupt(format!(
                "{name} B-tree node 0 is not a header node"
            )));
        }
        let h = header.record(0)?;
        tree.depth = be_u16(h, 0)?;
        tree.root = be_u32(h, 2)?;
        tree.leaf_records = be_u32(h, 6)?;
        tree.max_key_len = be_u16(h, 20)?;
        tree.total_nodes = be_u32(h, 22)?;
        tree.key_compare_type = u8_at(h, 37)?;
        tree.attributes = be_u32(h, 38)?;
        let fork_nodes = tree.fork.logical_size / u64::from(node_size);
        if u64::from(tree.total_nodes) > fork_nodes || tree.root >= tree.total_nodes {
            return Err(corrupt(format!(
                "{name} B-tree header: {} nodes, root {}, file holds {fork_nodes} nodes",
                tree.total_nodes, tree.root
            )));
        }
        Ok(tree)
    }

    fn node(&self, num: u32) -> Result<Arc<Node>> {
        if num != 0 && num >= self.total_nodes {
            return Err(corrupt(format!(
                "{} B-tree: node {num} out of range",
                self.name
            )));
        }
        if let Some(n) = self.lock().get(&num) {
            return Ok(n);
        }
        let mut data = vec![0u8; self.node_size as usize];
        self.fork.read_exact_at(
            &*self.dev,
            u64::from(num) * u64::from(self.node_size),
            &mut data,
        )?;
        let node = Arc::new(
            Node::parse(num, data).map_err(|e| corrupt(format!("{} B-tree: {e}", self.name)))?,
        );
        self.lock().put(num, node.clone());
        Ok(node)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Lru<u32, Arc<Node>>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Key and data of record `i`.
    fn split<'a>(&self, node: &'a Node, i: usize) -> Result<(&'a [u8], &'a [u8])> {
        let rec = node.record(i)?;
        let (key_start, key_len) = if self.attributes & ATTR_BIG_KEYS != 0 {
            (2, usize::from(be_u16(rec, 0)?))
        } else {
            (1, usize::from(u8_at(rec, 0)?))
        };
        let key = slice(rec, key_start, key_len)?;
        let fixed_index_keys =
            node.kind == KIND_INDEX && self.attributes & ATTR_VARIABLE_INDEX_KEYS == 0;
        let data_off = if fixed_index_keys {
            key_start + usize::from(self.max_key_len)
        } else {
            key_start + key_len
        };
        let data_off = (data_off + 1) & !1;
        let data = rec
            .get(data_off..)
            .ok_or_else(|| corrupt("record data missing"))?;
        Ok((key, data))
    }

    /// Position of the first leaf record whose key is not less than the
    /// target. `cmp(key)` orders a record key relative to the target.
    pub fn seek(&self, cmp: &mut dyn FnMut(&[u8]) -> Result<Ordering>) -> Result<Option<Cursor>> {
        if self.root == 0 {
            return Ok(None);
        }
        let mut num = self.root;
        let mut expect: Option<u8> = None;
        for _ in 0..MAX_DEPTH {
            let node = self.node(num)?;
            if expect.is_some_and(|h| h != node.height) {
                return Err(corrupt(format!(
                    "{} B-tree: node {num} has wrong height",
                    self.name
                )));
            }
            match node.kind {
                KIND_INDEX => {
                    if node.height < 2 || node.len() == 0 {
                        return Err(corrupt(format!(
                            "{} B-tree: bad index node {num}",
                            self.name
                        )));
                    }
                    let mut child = be_u32(self.split(&node, 0)?.1, 0)?;
                    for i in 1..node.len() {
                        let (key, data) = self.split(&node, i)?;
                        if cmp(key)? == Ordering::Greater {
                            break;
                        }
                        child = be_u32(data, 0)?;
                    }
                    num = child;
                    expect = Some(node.height - 1);
                }
                KIND_LEAF => {
                    let mut index = node.len();
                    for i in 0..node.len() {
                        if cmp(self.split(&node, i)?.0)? != Ordering::Less {
                            index = i;
                            break;
                        }
                    }
                    return self.normalize(Cursor { node, num, index });
                }
                kind => {
                    return Err(corrupt(format!(
                        "{} B-tree: node {num} has kind {kind} inside the tree",
                        self.name
                    )))
                }
            }
        }
        Err(corrupt(format!(
            "{} B-tree deeper than {MAX_DEPTH} levels",
            self.name
        )))
    }

    /// Move a cursor that sits past the end of its node to the next leaf.
    fn normalize(&self, mut cur: Cursor) -> Result<Option<Cursor>> {
        let mut visited = HashSet::from([cur.num]);
        while cur.index >= cur.node.len() {
            if cur.node.flink == 0 {
                return Ok(None);
            }
            cur = self.next_leaf(&cur, &mut visited)?;
        }
        Ok(Some(cur))
    }

    /// Cursor at the start of the leaf after `cur`; a leaf seen before in
    /// this walk means the chain loops.
    fn next_leaf(&self, cur: &Cursor, visited: &mut HashSet<u32>) -> Result<Cursor> {
        let num = cur.node.flink;
        if !visited.insert(num) {
            return Err(corrupt(format!(
                "{} B-tree: leaf chain loops at node {num}",
                self.name
            )));
        }
        Ok(Cursor {
            node: self.leaf(num)?,
            num,
            index: 0,
        })
    }

    fn leaf(&self, num: u32) -> Result<Arc<Node>> {
        let node = self.node(num)?;
        if node.kind != KIND_LEAF {
            return Err(corrupt(format!(
                "{} B-tree: leaf chain reaches non-leaf node {num}",
                self.name
            )));
        }
        Ok(node)
    }

    /// Visit leaf records in key order from `from` until `f` returns false.
    pub fn scan(&self, from: Option<Cursor>, f: &mut RecordFn<'_>) -> Result<()> {
        let Some(mut cur) = from else {
            return Ok(());
        };
        let mut visited = HashSet::from([cur.num]);
        loop {
            for i in cur.index..cur.node.len() {
                let (key, data) = self.split(&cur.node, i)?;
                if !f(key, data)? {
                    return Ok(());
                }
            }
            if cur.node.flink == 0 {
                return Ok(());
            }
            cur = self.next_leaf(&cur, &mut visited)?;
        }
    }

    /// The leaf record whose key equals the target, as owned `(key, data)`.
    pub fn find(
        &self,
        cmp: &mut dyn FnMut(&[u8]) -> Result<Ordering>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(cur) = self.seek(cmp)? else {
            return Ok(None);
        };
        let (key, data) = self.split(&cur.node, cur.index)?;
        Ok((cmp(key)? == Ordering::Equal).then(|| (key.to_vec(), data.to_vec())))
    }
}
