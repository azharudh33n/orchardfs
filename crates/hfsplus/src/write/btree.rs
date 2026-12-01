//! Mutable HFS+ B-trees (TN1150 "B-Trees"): find, insert, delete and
//! replace records; node split and merge; index levels that grow and
//! shrink; header node and map nodes kept exact.
//!
//! Invariants kept after every operation (these are what `fsck_hfs`
//! checks):
//! * records in every node sorted by key; nodes at one level linked in key
//!   order by `fLink`/`bLink`; leaves have height 1, index nodes one more
//!   than their children, the root has height `treeDepth`;
//! * every index record's key equals the first key of its child;
//! * header: `rootNode`, `treeDepth`, `leafRecords`, `firstLeafNode`,
//!   `lastLeafNode`, `totalNodes`, `freeNodes` exact; the node map has a
//!   bit set for exactly the header, map and tree nodes in use;
//! * free nodes are zero-filled (`kHFSUnusedNodeFixBit`).
//!
//! The tree never grows here: callers make sure `freeNodes` covers the
//! worst case first ([`Tree::nodes_for_insert`]) and add space with
//! [`Tree::add_space`].

use std::cmp::Ordering;

use orchardfs_vfs::{Error, Result};

use crate::btree::{KIND_HEADER, KIND_INDEX, KIND_LEAF};
use crate::bytes::{be_u16, be_u32, corrupt, utf16_units};
use crate::catalog;
use crate::volume::Extent;

use super::store::Store;

pub const KIND_MAP: i8 = 2;

/// A leaf record as `(key, data)`.
pub type KeyData = (Vec<u8>, Vec<u8>);
/// Callback over leaf records: key and data; false stops.
pub type RecordFn<'a> = dyn FnMut(&[u8], &[u8]) -> Result<bool> + 'a;
const DESCRIPTOR_LEN: usize = 14;
const MAX_DEPTH: usize = 16;
pub const ATTR_BAD_CLOSE: u32 = 1;
pub const ATTR_BIG_KEYS: u32 = 2;
pub const ATTR_VARIABLE_INDEX_KEYS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeKind {
    Extents,
    Catalog,
    Attributes,
}

/// One node as a list of raw records.
#[derive(Debug, Clone)]
pub struct NodeBuf {
    pub flink: u32,
    pub blink: u32,
    pub kind: i8,
    pub height: u8,
    pub recs: Vec<Vec<u8>>,
}

/// Record start offsets plus the free-space offset of a raw node.
pub fn record_offsets(num: u32, data: &[u8]) -> Result<Vec<usize>> {
    let size = data.len();
    let records = usize::from(be_u16(data, 10)?);
    let table_len = 2 * (records + 1);
    if DESCRIPTOR_LEN + table_len > size {
        return Err(corrupt(format!("node {num}: {records} records do not fit")));
    }
    let mut offsets = Vec::with_capacity(records + 1);
    let mut prev = DESCRIPTOR_LEN;
    for i in 0..=records {
        let off = usize::from(be_u16(data, size - 2 * (i + 1))?);
        if off < prev || off > size - table_len {
            return Err(corrupt(format!("node {num}: bad record offset {off}")));
        }
        offsets.push(off);
        prev = off;
    }
    Ok(offsets)
}

impl NodeBuf {
    pub fn parse(num: u32, data: &[u8]) -> Result<Self> {
        let offsets = record_offsets(num, data)?;
        let recs = offsets
            .windows(2)
            .map(|w| data[w[0]..w[1]].to_vec())
            .collect();
        Ok(Self {
            flink: be_u32(data, 0)?,
            blink: be_u32(data, 4)?,
            kind: data[8] as i8,
            height: data[9],
            recs,
        })
    }

    pub fn used(&self) -> usize {
        used(&self.recs)
    }

    pub fn to_bytes(&self, node_size: usize) -> Result<Vec<u8>> {
        if self.used() > node_size {
            return Err(corrupt("B-tree node overflow"));
        }
        let mut b = vec![0u8; node_size];
        b[0..4].copy_from_slice(&self.flink.to_be_bytes());
        b[4..8].copy_from_slice(&self.blink.to_be_bytes());
        b[8] = self.kind as u8;
        b[9] = self.height;
        b[10..12].copy_from_slice(&(self.recs.len() as u16).to_be_bytes());
        let mut off = DESCRIPTOR_LEN;
        for (i, r) in self.recs.iter().enumerate() {
            b[node_size - 2 * (i + 1)..node_size - 2 * i]
                .copy_from_slice(&(off as u16).to_be_bytes());
            b[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        let i = self.recs.len();
        b[node_size - 2 * (i + 1)..node_size - 2 * i].copy_from_slice(&(off as u16).to_be_bytes());
        Ok(b)
    }
}

fn used(recs: &[Vec<u8>]) -> usize {
    DESCRIPTOR_LEN + recs.iter().map(Vec::len).sum::<usize>() + 2 * (recs.len() + 1)
}

/// B-tree header record fields this module maintains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub depth: u16,
    pub root: u32,
    pub leaf_records: u32,
    pub first_leaf: u32,
    pub last_leaf: u32,
    pub node_size: u16,
    pub max_key_len: u16,
    pub total_nodes: u32,
    pub free_nodes: u32,
    pub clump_size: u32,
    pub btree_type: u8,
    pub key_compare_type: u8,
    pub attributes: u32,
}

impl Header {
    pub fn parse(node0: &[u8]) -> Result<Self> {
        let h = node0
            .get(DESCRIPTOR_LEN..DESCRIPTOR_LEN + 106)
            .ok_or_else(|| corrupt("B-tree header node truncated"))?;
        Ok(Self {
            depth: be_u16(h, 0)?,
            root: be_u32(h, 2)?,
            leaf_records: be_u32(h, 6)?,
            first_leaf: be_u32(h, 10)?,
            last_leaf: be_u32(h, 14)?,
            node_size: be_u16(h, 18)?,
            max_key_len: be_u16(h, 20)?,
            total_nodes: be_u32(h, 22)?,
            free_nodes: be_u32(h, 26)?,
            clump_size: be_u32(h, 32)?,
            btree_type: h[36],
            key_compare_type: h[37],
            attributes: be_u32(h, 38)?,
        })
    }

    /// Write the mutable fields into a raw header node.
    fn store(&self, node0: &mut [u8]) {
        let h = &mut node0[DESCRIPTOR_LEN..DESCRIPTOR_LEN + 106];
        h[0..2].copy_from_slice(&self.depth.to_be_bytes());
        h[2..6].copy_from_slice(&self.root.to_be_bytes());
        h[6..10].copy_from_slice(&self.leaf_records.to_be_bytes());
        h[10..14].copy_from_slice(&self.first_leaf.to_be_bytes());
        h[14..18].copy_from_slice(&self.last_leaf.to_be_bytes());
        h[22..26].copy_from_slice(&self.total_nodes.to_be_bytes());
        h[26..30].copy_from_slice(&self.free_nodes.to_be_bytes());
    }
}

/// A B-tree file the writer can change.
#[derive(Debug, Clone)]
pub struct Tree {
    pub kind: TreeKind,
    pub node_size: u32,
    pub max_key_len: u16,
    pub var_index_keys: bool,
    /// Catalog only: binary name compare (HFSX `kHFSBinaryCompare`).
    pub case_sensitive: bool,
    pub block_size: u32,
    /// The tree file's extents (inline plus overflow), in fork order.
    pub extents: Vec<Extent>,
}

struct Level {
    num: u32,
    node: NodeBuf,
    /// Leaf: insertion position. Index: child record followed.
    idx: usize,
}

/// What happened to a node, for its parent.
#[derive(Default)]
struct Effect {
    /// The node left the tree; its index record goes.
    removed: bool,
    /// The node absorbed its right sibling; the sibling's record goes.
    absorbed_right: bool,
    /// The node's first key changed; its index record is rewritten.
    first_changed: bool,
}

fn even(n: usize) -> usize {
    (n + 1) & !1
}

impl Tree {
    /// Open the tree in a file with `extents`; checks the header.
    pub fn open(
        store: &Store,
        kind: TreeKind,
        block_size: u32,
        extents: Vec<Extent>,
        case_sensitive: bool,
    ) -> Result<Self> {
        let mut t = Self {
            kind,
            node_size: 512,
            max_key_len: 0,
            var_index_keys: false,
            case_sensitive,
            block_size,
            extents,
        };
        let mut first = [0u8; 512];
        t.read_bytes(store, 0, &mut first)?;
        let h = Header::parse(&first)?;
        let ns = u32::from(h.node_size);
        if !ns.is_power_of_two() || !(512..=32768).contains(&ns) {
            return Err(corrupt(format!("{kind:?} B-tree node size {ns}")));
        }
        t.node_size = ns;
        t.max_key_len = h.max_key_len;
        t.var_index_keys = h.attributes & ATTR_VARIABLE_INDEX_KEYS != 0;
        let file_nodes = t.file_bytes() / u64::from(ns);
        if u64::from(h.total_nodes) > file_nodes || h.free_nodes > h.total_nodes {
            return Err(corrupt(format!(
                "{kind:?} B-tree header: {} nodes, {} free, file holds {file_nodes}",
                h.total_nodes, h.free_nodes
            )));
        }
        Ok(t)
    }

    pub fn file_bytes(&self) -> u64 {
        self.extents.iter().map(|e| u64::from(e.count)).sum::<u64>() * u64::from(self.block_size)
    }

    /// Physical runs `(offset, len)` covering file bytes `[off, off + len)`.
    pub fn phys_runs(&self, mut off: u64, mut len: u64) -> Result<Vec<(u64, u64)>> {
        let bs = u64::from(self.block_size);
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
            return Err(corrupt(format!(
                "{:?} B-tree: node outside its file",
                self.kind
            )));
        }
        Ok(out)
    }

    fn read_bytes(&self, store: &Store, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        for (p, n) in self.phys_runs(off, buf.len() as u64)? {
            store.read(p, &mut buf[done..done + n as usize])?;
            done += n as usize;
        }
        Ok(())
    }

    fn write_bytes(&self, store: &Store, off: u64, data: &[u8]) -> Result<()> {
        let mut done = 0usize;
        for (p, n) in self.phys_runs(off, data.len() as u64)? {
            store.write_meta(p, &data[done..done + n as usize])?;
            done += n as usize;
        }
        Ok(())
    }

    fn node_off(&self, num: u32) -> u64 {
        u64::from(num) * u64::from(self.node_size)
    }

    pub fn read_raw(&self, store: &Store, num: u32) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.node_size as usize];
        self.read_bytes(store, self.node_off(num), &mut b)?;
        Ok(b)
    }

    fn write_raw(&self, store: &Store, num: u32, data: &[u8]) -> Result<()> {
        self.write_bytes(store, self.node_off(num), data)
    }

    pub fn header(&self, store: &Store) -> Result<Header> {
        Header::parse(&self.read_raw(store, 0)?)
    }

    fn set_header(&self, store: &Store, h: &Header) -> Result<()> {
        let mut raw = self.read_raw(store, 0)?;
        h.store(&mut raw);
        self.write_raw(store, 0, &raw)
    }

    fn read_node(&self, store: &Store, h: &Header, num: u32) -> Result<NodeBuf> {
        if num == 0 || num >= h.total_nodes {
            return Err(corrupt(format!(
                "{:?} B-tree: node {num} out of range",
                self.kind
            )));
        }
        NodeBuf::parse(num, &self.read_raw(store, num)?)
            .map_err(|e| corrupt(format!("{:?} B-tree: {e}", self.kind)))
    }

    fn write_node(&self, store: &Store, num: u32, node: &NodeBuf) -> Result<()> {
        self.write_raw(store, num, &node.to_bytes(self.node_size as usize)?)
    }

    // ----- keys and records -------------------------------------------------

    /// Order two raw keys (without the key length field).
    pub fn cmp_keys(&self, a: &[u8], b: &[u8]) -> Result<Ordering> {
        match self.kind {
            TreeKind::Catalog => {
                let (parent, name) = catalog::parse_key(b)?;
                let name: Vec<u16> = utf16_units(name).collect();
                catalog::compare_key(a, parent, &name, self.case_sensitive)
            }
            TreeKind::Extents => {
                let k = |x: &[u8]| -> Result<(u32, u8, u32)> {
                    Ok((
                        be_u32(x, 2)?,
                        *x.first().ok_or_else(|| corrupt("short key"))?,
                        be_u32(x, 6)?,
                    ))
                };
                Ok(k(a)?.cmp(&k(b)?))
            }
            TreeKind::Attributes => {
                let k = |x: &[u8]| -> Result<(u32, Vec<u16>, u32)> {
                    let len = usize::from(be_u16(x, 10)?);
                    let name = crate::bytes::slice(x, 12, len * 2)?;
                    Ok((be_u32(x, 2)?, utf16_units(name).collect(), be_u32(x, 6)?))
                };
                Ok(k(a)?.cmp(&k(b)?))
            }
        }
    }

    fn rec_key<'a>(&self, rec: &'a [u8]) -> Result<&'a [u8]> {
        let kl = usize::from(be_u16(rec, 0)?);
        if kl > usize::from(self.max_key_len).max(6) {
            return Err(corrupt(format!("{:?} B-tree: key length {kl}", self.kind)));
        }
        rec.get(2..2 + kl)
            .ok_or_else(|| corrupt("B-tree record truncated"))
    }

    fn data_off(&self, rec: &[u8], index: bool) -> Result<usize> {
        let kl = if index && !self.var_index_keys {
            usize::from(self.max_key_len)
        } else {
            usize::from(be_u16(rec, 0)?)
        };
        Ok(even(2 + kl))
    }

    fn rec_data<'a>(&self, rec: &'a [u8]) -> Result<&'a [u8]> {
        let off = self.data_off(rec, false)?;
        rec.get(off..)
            .ok_or_else(|| corrupt("B-tree record data missing"))
    }

    fn child(&self, rec: &[u8]) -> Result<u32> {
        be_u32(rec, self.data_off(rec, true)?)
    }

    pub fn leaf_record(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut r = Vec::with_capacity(even(2 + key.len()) + data.len() + 1);
        r.extend_from_slice(&(key.len() as u16).to_be_bytes());
        r.extend_from_slice(key);
        r.resize(even(r.len()), 0);
        r.extend_from_slice(data);
        r.resize(even(r.len()), 0);
        r
    }

    fn index_record(&self, key: &[u8], child: u32) -> Vec<u8> {
        let mut key = key.to_vec();
        if !self.var_index_keys {
            key.resize(usize::from(self.max_key_len), 0);
        }
        let mut r = Vec::with_capacity(even(2 + key.len()) + 4);
        r.extend_from_slice(&(key.len() as u16).to_be_bytes());
        r.extend_from_slice(&key);
        r.resize(even(r.len()), 0);
        r.extend_from_slice(&child.to_be_bytes());
        r
    }

    fn first_key(&self, node: &NodeBuf) -> Result<Vec<u8>> {
        let rec = node
            .recs
            .first()
            .ok_or_else(|| corrupt("empty B-tree node"))?;
        Ok(self.rec_key(rec)?.to_vec())
    }

    /// Largest leaf record that still fits in an empty node.
    pub fn max_record(&self) -> usize {
        self.node_size as usize - DESCRIPTOR_LEN - 4
    }

    // ----- search -----------------------------------------------------------

    fn descend(&self, store: &Store, h: &Header, key: &[u8]) -> Result<Vec<Level>> {
        let mut path = Vec::new();
        let mut num = h.root;
        let mut height = h.depth;
        for _ in 0..MAX_DEPTH {
            let node = self.read_node(store, h, num)?;
            if u16::from(node.height) != height {
                return Err(corrupt(format!(
                    "{:?} B-tree: node {num} has height {}, expected {height}",
                    self.kind, node.height
                )));
            }
            match node.kind {
                KIND_INDEX if height > 1 && !node.recs.is_empty() => {
                    let mut idx = 0;
                    for (i, r) in node.recs.iter().enumerate().skip(1) {
                        if self.cmp_keys(self.rec_key(r)?, key)? == Ordering::Greater {
                            break;
                        }
                        idx = i;
                    }
                    let child = self.child(&node.recs[idx])?;
                    path.push(Level { num, node, idx });
                    num = child;
                    height -= 1;
                }
                KIND_LEAF if height == 1 => {
                    let mut idx = node.recs.len();
                    for (i, r) in node.recs.iter().enumerate() {
                        if self.cmp_keys(self.rec_key(r)?, key)? != Ordering::Less {
                            idx = i;
                            break;
                        }
                    }
                    path.push(Level { num, node, idx });
                    return Ok(path);
                }
                k => {
                    return Err(corrupt(format!(
                        "{:?} B-tree: node {num} of kind {k} at height {height}",
                        self.kind
                    )))
                }
            }
        }
        Err(corrupt(format!(
            "{:?} B-tree deeper than {MAX_DEPTH}",
            self.kind
        )))
    }

    /// The record whose key equals `key`: `(stored key, data)`.
    pub fn find(&self, store: &Store, key: &[u8]) -> Result<Option<KeyData>> {
        let h = self.header(store)?;
        if h.root == 0 {
            return Ok(None);
        }
        let path = self.descend(store, &h, key)?;
        let leaf = path.last().expect("descend returns a leaf");
        let Some(rec) = leaf.node.recs.get(leaf.idx) else {
            return Ok(None);
        };
        let k = self.rec_key(rec)?;
        if self.cmp_keys(k, key)? != Ordering::Equal {
            return Ok(None);
        }
        Ok(Some((k.to_vec(), self.rec_data(rec)?.to_vec())))
    }

    /// Visit records with keys not less than `key`, in order, until `f`
    /// returns false.
    pub fn scan_from(&self, store: &Store, key: &[u8], f: &mut RecordFn<'_>) -> Result<()> {
        let h = self.header(store)?;
        if h.root == 0 {
            return Ok(());
        }
        let path = self.descend(store, &h, key)?;
        let leaf = path.into_iter().last().expect("descend returns a leaf");
        let (mut node, mut idx) = (leaf.node, leaf.idx);
        for _ in 0..=h.total_nodes {
            for rec in &node.recs[idx..] {
                if !f(self.rec_key(rec)?, self.rec_data(rec)?)? {
                    return Ok(());
                }
            }
            if node.flink == 0 {
                return Ok(());
            }
            let next = node.flink;
            node = self.read_node(store, &h, next)?;
            if node.kind != KIND_LEAF {
                return Err(corrupt(format!(
                    "{:?} B-tree: leaf chain reaches node {next}",
                    self.kind
                )));
            }
            idx = 0;
        }
        Err(corrupt(format!("{:?} B-tree: leaf chain loops", self.kind)))
    }

    // ----- node map ---------------------------------------------------------

    /// Map records: `(node, byte offset in node, length)`, in bit order.
    fn map_segments(&self, store: &Store, h: &Header) -> Result<Vec<(u32, usize, usize)>> {
        let raw = self.read_raw(store, 0)?;
        let offs = record_offsets(0, &raw)?;
        if raw[8] as i8 != KIND_HEADER || offs.len() < 4 {
            return Err(corrupt(format!("{:?} B-tree: bad header node", self.kind)));
        }
        let mut segs = vec![(0u32, offs[2], offs[3] - offs[2])];
        let mut next = be_u32(&raw, 0)?;
        let mut hops = 0u32;
        while next != 0 {
            hops += 1;
            if next >= h.total_nodes || hops > h.total_nodes {
                return Err(corrupt(format!(
                    "{:?} B-tree: bad map node chain",
                    self.kind
                )));
            }
            let m = self.read_raw(store, next)?;
            let offs = record_offsets(next, &m)?;
            if m[8] as i8 != KIND_MAP || offs.len() < 2 {
                return Err(corrupt(format!(
                    "{:?} B-tree: node {next} is not a map node",
                    self.kind
                )));
            }
            segs.push((next, offs[0], offs[1] - offs[0]));
            next = be_u32(&m, 0)?;
        }
        Ok(segs)
    }

    /// Node numbers marked in use, checked against `freeNodes`.
    pub fn used_nodes(&self, store: &Store) -> Result<Vec<u32>> {
        let h = self.header(store)?;
        let mut out = Vec::new();
        let mut base = 0u32;
        for (num, off, len) in self.map_segments(store, &h)? {
            let raw = self.read_raw(store, num)?;
            for (i, &byte) in raw[off..off + len].iter().enumerate() {
                for bit in 0..8 {
                    let n = base + (i * 8 + bit) as u32;
                    if byte & (0x80 >> bit) != 0 {
                        if n >= h.total_nodes {
                            return Err(corrupt(format!(
                                "{:?} B-tree: map marks node {n} past the end",
                                self.kind
                            )));
                        }
                        out.push(n);
                    }
                }
            }
            base += (len * 8) as u32;
        }
        let bits: usize = self.map_segments(store, &h)?.iter().map(|s| s.2 * 8).sum();
        if bits < h.total_nodes as usize {
            return Err(corrupt(format!(
                "{:?} B-tree: map covers {bits} of {} nodes",
                self.kind, h.total_nodes
            )));
        }
        if h.total_nodes - out.len() as u32 != h.free_nodes {
            return Err(corrupt(format!(
                "{:?} B-tree: header says {} free nodes, map says {}",
                self.kind,
                h.free_nodes,
                h.total_nodes - out.len() as u32
            )));
        }
        Ok(out)
    }

    fn set_map_bit(&self, store: &Store, h: &Header, n: u32, on: bool) -> Result<()> {
        let mut base = 0usize;
        for (num, off, len) in self.map_segments(store, h)? {
            let n = n as usize;
            if n < base + len * 8 {
                let rel = n - base;
                let mut raw = self.read_raw(store, num)?;
                let byte = &mut raw[off + rel / 8];
                let mask = 0x80u8 >> (rel % 8);
                if (*byte & mask != 0) == on {
                    return Err(corrupt(format!(
                        "{:?} B-tree: node {n} already {}",
                        self.kind,
                        if on { "in use" } else { "free" }
                    )));
                }
                *byte ^= mask;
                return self.write_raw(store, num, &raw);
            }
            base += len * 8;
        }
        Err(corrupt(format!(
            "{:?} B-tree: node {n} outside the map",
            self.kind
        )))
    }

    fn alloc_node(&self, store: &Store, h: &mut Header) -> Result<u32> {
        if h.free_nodes == 0 {
            return Err(Error::NoSpace);
        }
        let mut base = 0u32;
        for (num, off, len) in self.map_segments(store, h)? {
            let raw = self.read_raw(store, num)?;
            for (i, &byte) in raw[off..off + len].iter().enumerate() {
                if byte == 0xFF {
                    continue;
                }
                let bit = byte.leading_ones();
                let n = base + i as u32 * 8 + bit;
                if n >= h.total_nodes {
                    break;
                }
                self.set_map_bit(store, h, n, true)?;
                h.free_nodes -= 1;
                return Ok(n);
            }
            base += (len * 8) as u32;
        }
        Err(corrupt(format!(
            "{:?} B-tree: no free node in the map",
            self.kind
        )))
    }

    fn free_node(&self, store: &Store, h: &mut Header, n: u32) -> Result<()> {
        self.set_map_bit(store, h, n, false)?;
        self.write_raw(store, n, &vec![0u8; self.node_size as usize])?;
        h.free_nodes += 1;
        Ok(())
    }

    /// Free nodes an insert may need: a split at every level plus a root.
    pub fn nodes_for_insert(&self, store: &Store) -> Result<u32> {
        let h = self.header(store)?;
        // Splits can be three-way in small nodes; count two per level.
        Ok(2 * u32::from(h.depth) + 2)
    }

    /// Append `new` extents (already allocated and zeroed) to the tree file
    /// and make their nodes available, adding map nodes when the map is
    /// too small.
    pub fn add_space(&mut self, store: &Store, new: &[Extent]) -> Result<()> {
        let mut h = self.header(store)?;
        for e in new {
            match self.extents.last_mut() {
                Some(l) if l.start + l.count == e.start => l.count += e.count,
                _ => self.extents.push(*e),
            }
        }
        let nodes = self.file_bytes() / u64::from(self.node_size);
        let total = u32::try_from(nodes).map_err(|_| corrupt("B-tree file too large"))?;
        if total <= h.total_nodes {
            return Ok(());
        }
        let old_total = h.total_nodes;
        let mut next_new = old_total;
        h.free_nodes += total - old_total;
        h.total_nodes = total;
        loop {
            let raw0 = self.read_raw(store, 0)?;
            let offs = record_offsets(0, &raw0)?;
            let mut capacity = (offs[3] - offs[2]) * 8;
            let mut last = 0u32;
            let mut next = be_u32(&raw0, 0)?;
            let mut hops = 0;
            while next != 0 {
                hops += 1;
                if hops > total {
                    return Err(corrupt("B-tree map chain loops"));
                }
                let m = self.read_raw(store, next)?;
                let o = record_offsets(next, &m)?;
                capacity += (o[1] - o[0]) * 8;
                last = next;
                next = be_u32(&m, 0)?;
            }
            if capacity >= total as usize {
                break;
            }
            // New map node: the next new node. Its bit is either inside the
            // current map or inside the new map node itself.
            let num = next_new;
            next_new += 1;
            if num >= total {
                return Err(corrupt("B-tree growth too small for its map"));
            }
            let ns = self.node_size as usize;
            let map = NodeBuf {
                flink: 0,
                blink: 0,
                kind: KIND_MAP,
                height: 0,
                recs: vec![vec![0u8; ns - 20]],
            };
            let mut bytes = map.to_bytes(ns)?;
            if num as usize >= capacity {
                let rel = num as usize - capacity;
                bytes[DESCRIPTOR_LEN + rel / 8] |= 0x80 >> (rel % 8);
            }
            self.write_raw(store, num, &bytes)?;
            let mut prev = self.read_raw(store, last)?;
            prev[0..4].copy_from_slice(&num.to_be_bytes());
            self.write_raw(store, last, &prev)?;
            if (num as usize) < capacity {
                self.set_map_bit(store, &h, num, true)?;
            }
            h.free_nodes -= 1;
        }
        self.set_header(store, &h)
    }

    // ----- changes ----------------------------------------------------------

    /// Insert a record. [`Error::AlreadyExists`] when the key is present.
    /// The caller has made [`Tree::nodes_for_insert`] nodes free.
    pub fn insert(&self, store: &Store, key: &[u8], data: &[u8]) -> Result<()> {
        let rec = self.leaf_record(key, data);
        if rec.len() > self.max_record() {
            return Err(Error::Unsupported(format!(
                "{:?} record of {} bytes does not fit in a {}-byte node",
                self.kind,
                rec.len(),
                self.node_size
            )));
        }
        let mut h = self.header(store)?;
        if h.root == 0 {
            let n = self.alloc_node(store, &mut h)?;
            let node = NodeBuf {
                flink: 0,
                blink: 0,
                kind: KIND_LEAF,
                height: 1,
                recs: vec![rec],
            };
            self.write_node(store, n, &node)?;
            h.root = n;
            h.depth = 1;
            h.first_leaf = n;
            h.last_leaf = n;
            h.leaf_records = 1;
            return self.set_header(store, &h);
        }
        let mut path = self.descend(store, &h, key)?;
        let last = path.len() - 1;
        {
            let leaf = &mut path[last];
            if let Some(r) = leaf.node.recs.get(leaf.idx) {
                if self.cmp_keys(self.rec_key(r)?, key)? == Ordering::Equal {
                    return Err(Error::AlreadyExists);
                }
            }
            leaf.node.recs.insert(leaf.idx, rec);
        }
        h.leaf_records += 1;
        let mut first_changed = path[last].idx == 0;
        let mut siblings: Vec<(Vec<u8>, u32)> = Vec::new();
        for level in (0..path.len()).rev() {
            if level < last {
                let child_first = self.first_key(&path[level + 1].node)?;
                let child_num = path[level + 1].num;
                let e = &mut path[level];
                if first_changed {
                    e.node.recs[e.idx] = self.index_record(&child_first, child_num);
                }
                for (i, (k, n)) in siblings.drain(..).enumerate() {
                    e.node.recs.insert(e.idx + 1 + i, self.index_record(&k, n));
                }
                first_changed = first_changed && e.idx == 0;
            }
            let e = &mut path[level];
            if e.node.used() <= self.node_size as usize {
                self.write_node(store, e.num, &e.node)?;
                if !first_changed {
                    return self.set_header(store, &h);
                }
                continue;
            }
            // Split into the node itself plus new right siblings.
            let groups = self.split(std::mem::take(&mut e.node.recs))?;
            let mut nums = vec![e.num];
            for _ in 1..groups.len() {
                nums.push(self.alloc_node(store, &mut h)?);
            }
            let old_flink = e.node.flink;
            let (kind, height) = (e.node.kind, e.node.height);
            let mut nodes: Vec<NodeBuf> = Vec::new();
            for (i, recs) in groups.into_iter().enumerate() {
                nodes.push(NodeBuf {
                    flink: nums.get(i + 1).copied().unwrap_or(old_flink),
                    blink: if i == 0 { e.node.blink } else { nums[i - 1] },
                    kind,
                    height,
                    recs,
                });
            }
            let new_last = *nums.last().expect("at least two groups");
            if old_flink != 0 {
                let mut next = self.read_node(store, &h, old_flink)?;
                next.blink = new_last;
                self.write_node(store, old_flink, &next)?;
            } else if kind == KIND_LEAF {
                h.last_leaf = new_last;
            }
            for (i, n) in nodes.iter().enumerate() {
                self.write_node(store, nums[i], n)?;
                if i > 0 {
                    siblings.push((self.first_key(n)?, nums[i]));
                }
            }
            e.node = nodes.swap_remove(0);
        }
        if !siblings.is_empty() {
            // The root split: a new root above it.
            let old_root = &path[0];
            let mut recs = vec![self.index_record(&self.first_key(&old_root.node)?, old_root.num)];
            for (k, n) in &siblings {
                recs.push(self.index_record(k, *n));
            }
            let root = NodeBuf {
                flink: 0,
                blink: 0,
                kind: KIND_INDEX,
                height: old_root.node.height + 1,
                recs,
            };
            if root.used() > self.node_size as usize {
                return Err(corrupt("B-tree root split does not fit"));
            }
            let n = self.alloc_node(store, &mut h)?;
            self.write_node(store, n, &root)?;
            h.root = n;
            h.depth += 1;
        }
        self.set_header(store, &h)
    }

    /// Split records into nodes that fit: two balanced halves when
    /// possible, else greedy packing.
    fn split(&self, recs: Vec<Vec<u8>>) -> Result<Vec<Vec<Vec<u8>>>> {
        let cap = self.node_size as usize;
        let n = recs.len();
        let total: usize = recs.iter().map(Vec::len).sum();
        let mut best: Option<(usize, usize)> = None;
        let mut prefix = 0usize;
        for m in 1..n {
            prefix += recs[m - 1].len();
            let left = DESCRIPTOR_LEN + prefix + 2 * (m + 1);
            let right = DESCRIPTOR_LEN + (total - prefix) + 2 * (n - m + 1);
            if left <= cap && right <= cap {
                let diff = left.abs_diff(right);
                if best.is_none_or(|(_, d)| diff < d) {
                    best = Some((m, diff));
                }
            }
        }
        if let Some((m, _)) = best {
            let mut left = recs;
            let right = left.split_off(m);
            return Ok(vec![left, right]);
        }
        let mut out: Vec<Vec<Vec<u8>>> = vec![Vec::new()];
        for r in recs {
            let cur = out.last_mut().expect("non-empty");
            let mut tryv = cur.clone();
            tryv.push(r.clone());
            if used(&tryv) <= cap {
                cur.push(r);
            } else {
                if cur.is_empty() {
                    return Err(corrupt("B-tree record larger than a node"));
                }
                out.push(vec![r]);
            }
        }
        Ok(out)
    }

    /// Delete the record with `key`. [`Error::NotFound`] when absent.
    pub fn delete(&self, store: &Store, key: &[u8]) -> Result<()> {
        let mut h = self.header(store)?;
        if h.root == 0 {
            return Err(Error::NotFound);
        }
        let mut path = self.descend(store, &h, key)?;
        let last = path.len() - 1;
        {
            let leaf = &mut path[last];
            let found = match leaf.node.recs.get(leaf.idx) {
                Some(r) => self.cmp_keys(self.rec_key(r)?, key)? == Ordering::Equal,
                None => false,
            };
            if !found {
                return Err(Error::NotFound);
            }
            leaf.node.recs.remove(leaf.idx);
        }
        h.leaf_records = h.leaf_records.saturating_sub(1);
        let mut effect = Effect {
            first_changed: path[last].idx == 0,
            ..Default::default()
        };
        for level in (0..path.len()).rev() {
            if level < last {
                let child_num = path[level + 1].num;
                let child_first = if effect.removed || path[level + 1].node.recs.is_empty() {
                    None
                } else {
                    Some(self.first_key(&path[level + 1].node)?)
                };
                let e = &mut path[level];
                let mut first_changed = false;
                if effect.absorbed_right {
                    if e.idx + 1 >= e.node.recs.len() {
                        return Err(corrupt("B-tree merge without a right sibling"));
                    }
                    e.node.recs.remove(e.idx + 1);
                }
                if effect.removed {
                    e.node.recs.remove(e.idx);
                    first_changed = e.idx == 0;
                } else if effect.first_changed {
                    let k = child_first.ok_or_else(|| corrupt("B-tree child became empty"))?;
                    e.node.recs[e.idx] = self.index_record(&k, child_num);
                    first_changed = e.idx == 0;
                }
                effect = Effect {
                    first_changed,
                    ..Default::default()
                };
            }
            // Parent position plus its left and right neighbour children.
            let parent = if level > 0 {
                let pl = &path[level - 1];
                let child_at = |i: usize| -> Result<Option<u32>> {
                    pl.node.recs.get(i).map(|r| self.child(r)).transpose()
                };
                let left = match pl.idx.checked_sub(1) {
                    Some(i) => child_at(i)?,
                    None => None,
                };
                Some((pl.idx, left, child_at(pl.idx + 1)?))
            } else {
                None
            };
            let e = &mut path[level];
            if e.node.recs.is_empty() {
                if level == 0 {
                    self.free_node(store, &mut h, e.num)?;
                    h.root = 0;
                    h.depth = 0;
                    h.first_leaf = 0;
                    h.last_leaf = 0;
                    h.leaf_records = 0;
                    return self.set_header(store, &h);
                }
                self.unlink(store, &mut h, &e.node, e.num)?;
                self.free_node(store, &mut h, e.num)?;
                effect.removed = true;
                continue;
            }
            if let Some((_, left_child, right_child)) = parent {
                let ns = self.node_size as usize;
                if right_child.is_some_and(|r| r != e.node.flink)
                    || left_child.is_some_and(|l| l != e.node.blink)
                {
                    return Err(corrupt(format!(
                        "{:?} B-tree: sibling links of node {} disagree with its parent",
                        self.kind, e.num
                    )));
                }
                if right_child.is_some() {
                    let rnum = e.node.flink;
                    let right = self.read_node(store, &h, rnum)?;
                    if e.node.used() + right.used() - DESCRIPTOR_LEN - 2 <= ns {
                        e.node.recs.extend(right.recs.iter().cloned());
                        e.node.flink = right.flink;
                        self.relink_after_removal(store, &mut h, &right, e.num)?;
                        self.free_node(store, &mut h, rnum)?;
                        self.write_node(store, e.num, &e.node)?;
                        effect.absorbed_right = true;
                        continue;
                    }
                } else if left_child.is_some() {
                    let lnum = e.node.blink;
                    let mut left = self.read_node(store, &h, lnum)?;
                    if e.node.used() + left.used() - DESCRIPTOR_LEN - 2 <= ns {
                        left.recs.extend(e.node.recs.iter().cloned());
                        left.flink = e.node.flink;
                        self.relink_after_removal(store, &mut h, &e.node, lnum)?;
                        self.free_node(store, &mut h, e.num)?;
                        self.write_node(store, lnum, &left)?;
                        effect = Effect {
                            removed: true,
                            ..Default::default()
                        };
                        continue;
                    }
                }
            }
            self.write_node(store, e.num, &e.node)?;
            if !effect.first_changed {
                break;
            }
        }
        self.collapse_root(store, &mut h)?;
        self.set_header(store, &h)
    }

    /// Unlink an emptied node from its level.
    fn unlink(&self, store: &Store, h: &mut Header, node: &NodeBuf, num: u32) -> Result<()> {
        if node.blink != 0 {
            let mut l = self.read_node(store, h, node.blink)?;
            l.flink = node.flink;
            self.write_node(store, node.blink, &l)?;
        }
        if node.flink != 0 {
            let mut r = self.read_node(store, h, node.flink)?;
            r.blink = node.blink;
            self.write_node(store, node.flink, &r)?;
        }
        if node.kind == KIND_LEAF {
            if h.first_leaf == num {
                h.first_leaf = node.flink;
            }
            if h.last_leaf == num {
                h.last_leaf = node.blink;
            }
        }
        Ok(())
    }

    /// `removed` was merged into `into` (its left neighbour): fix the
    /// back link of the node after it and the last-leaf pointer.
    fn relink_after_removal(
        &self,
        store: &Store,
        h: &mut Header,
        removed: &NodeBuf,
        into: u32,
    ) -> Result<()> {
        if removed.flink != 0 {
            let mut r = self.read_node(store, h, removed.flink)?;
            r.blink = into;
            self.write_node(store, removed.flink, &r)?;
        }
        if removed.kind == KIND_LEAF && removed.flink == 0 {
            h.last_leaf = into;
        }
        Ok(())
    }

    /// While the root is an index node with one child, make the child the
    /// root.
    fn collapse_root(&self, store: &Store, h: &mut Header) -> Result<()> {
        for _ in 0..MAX_DEPTH {
            if h.root == 0 {
                return Ok(());
            }
            let root = self.read_node(store, h, h.root)?;
            if root.kind != KIND_INDEX || root.recs.len() != 1 {
                return Ok(());
            }
            let child = self.child(&root.recs[0])?;
            let old = h.root;
            self.free_node(store, h, old)?;
            h.root = child;
            h.depth -= 1;
        }
        Err(corrupt("B-tree root collapse loops"))
    }

    /// Replace the data of the record with `key` (its stored key is kept).
    /// Same-size records change in place; otherwise delete then insert, so
    /// the caller must have made [`Tree::nodes_for_insert`] nodes free.
    pub fn replace(&self, store: &Store, key: &[u8], data: &[u8]) -> Result<()> {
        let h = self.header(store)?;
        if h.root == 0 {
            return Err(Error::NotFound);
        }
        let mut path = self.descend(store, &h, key)?;
        let leaf = path.last_mut().expect("descend returns a leaf");
        let Some(rec) = leaf.node.recs.get(leaf.idx) else {
            return Err(Error::NotFound);
        };
        let stored = self.rec_key(rec)?.to_vec();
        if self.cmp_keys(&stored, key)? != Ordering::Equal {
            return Err(Error::NotFound);
        }
        let new = self.leaf_record(&stored, data);
        if new.len() == rec.len() {
            leaf.node.recs[leaf.idx] = new;
            return self.write_node(store, leaf.num, &leaf.node);
        }
        self.delete(store, &stored)?;
        self.insert(store, &stored, data)
    }

    /// Check the whole tree (the invariants listed in the module docs);
    /// returns every leaf record `(key, data)` in order.
    pub fn verify(&self, store: &Store) -> std::result::Result<Vec<KeyData>, String> {
        let name = format!("{:?} B-tree", self.kind);
        let err = |m: String| format!("{name}: {m}");
        let h = self.header(store).map_err(|e| err(e.to_string()))?;
        let used = self.used_nodes(store).map_err(|e| err(e.to_string()))?;
        let mut reached = vec![0u32];
        let mut m = self.read_raw(store, 0).map_err(|e| err(e.to_string()))?;
        loop {
            let f = be_u32(&m, 0).map_err(|e| err(e.to_string()))?;
            if f == 0 {
                break;
            }
            if reached.contains(&f) || f >= h.total_nodes {
                return Err(err("map node chain loops".into()));
            }
            reached.push(f);
            m = self.read_raw(store, f).map_err(|e| err(e.to_string()))?;
        }
        let mut recs = Vec::new();
        if h.root == 0 {
            if h.depth != 0 || h.leaf_records != 0 || h.first_leaf != 0 || h.last_leaf != 0 {
                return Err(err("empty tree with non-zero header fields".into()));
            }
        } else {
            let mut level = vec![(h.root, None::<Vec<u8>>)];
            let mut height = h.depth;
            while !level.is_empty() {
                if height == 0 || reached.len() > h.total_nodes as usize {
                    return Err(err("tree deeper than its depth".into()));
                }
                let mut next = Vec::new();
                let mut prev = 0u32;
                let mut last_key: Option<Vec<u8>> = None;
                for (i, (n, parent_key)) in level.iter().enumerate() {
                    let n = *n;
                    if reached.contains(&n) {
                        return Err(err(format!("node {n} reached twice")));
                    }
                    reached.push(n);
                    let node = self
                        .read_node(store, &h, n)
                        .map_err(|e| err(e.to_string()))?;
                    if u16::from(node.height) != height {
                        return Err(err(format!(
                            "node {n} height {} expected {height}",
                            node.height
                        )));
                    }
                    let want_kind = if height == 1 { KIND_LEAF } else { KIND_INDEX };
                    if node.kind != want_kind {
                        return Err(err(format!("node {n} kind {}", node.kind)));
                    }
                    if node.recs.is_empty() {
                        return Err(err(format!("node {n} is empty")));
                    }
                    if node.blink != prev {
                        return Err(err(format!(
                            "node {n} bLink {} expected {prev}",
                            node.blink
                        )));
                    }
                    let want_f = level.get(i + 1).map_or(0, |x| x.0);
                    if node.flink != want_f {
                        return Err(err(format!(
                            "node {n} fLink {} expected {want_f}",
                            node.flink
                        )));
                    }
                    prev = n;
                    let first = self.first_key(&node).map_err(|e| err(e.to_string()))?;
                    if let Some(pk) = parent_key {
                        if *pk != first {
                            return Err(err(format!(
                                "index key for node {n} differs from its first key"
                            )));
                        }
                    }
                    for r in &node.recs {
                        let k = self.rec_key(r).map_err(|e| err(e.to_string()))?;
                        if let Some(lk) = &last_key {
                            if self.cmp_keys(lk, k).map_err(|e| err(e.to_string()))?
                                != Ordering::Less
                            {
                                return Err(err(format!("keys out of order in node {n}")));
                            }
                        }
                        last_key = Some(k.to_vec());
                        if height > 1 {
                            let c = self.child(r).map_err(|e| err(e.to_string()))?;
                            next.push((c, Some(k.to_vec())));
                        } else {
                            let d = self.rec_data(r).map_err(|e| err(e.to_string()))?;
                            recs.push((k.to_vec(), d.to_vec()));
                        }
                    }
                }
                if height == 1
                    && (h.first_leaf != level[0].0 || h.last_leaf != level[level.len() - 1].0)
                {
                    return Err(err("first/last leaf pointers wrong".into()));
                }
                level = next;
                height -= 1;
            }
            if height != 0 {
                return Err(err("tree shallower than its depth".into()));
            }
        }
        if recs.len() != h.leaf_records as usize {
            return Err(err(format!(
                "leafRecords {} but {} records",
                h.leaf_records,
                recs.len()
            )));
        }
        reached.sort_unstable();
        if reached != used {
            return Err(err("node map does not match the nodes in use".into()));
        }
        for n in 1..h.total_nodes {
            if used.binary_search(&n).is_err() {
                let raw = self.read_raw(store, n).map_err(|e| err(e.to_string()))?;
                if raw.iter().any(|&b| b != 0) {
                    return Err(err(format!("unused node {n} is not erased")));
                }
            }
        }
        Ok(recs)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use orchardfs_vfs::{BlockDevice, WritableBlockDevice};
    use std::io;
    use std::sync::{Arc, Mutex};

    /// In-memory writable device.
    pub struct MemDev(pub Mutex<Vec<u8>>);

    impl BlockDevice for MemDev {
        fn size(&self) -> u64 {
            self.0.lock().unwrap().len() as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let d = self.0.lock().unwrap();
            let o = offset as usize;
            let src = d
                .get(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    impl WritableBlockDevice for MemDev {
        fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
            let mut d = self.0.lock().unwrap();
            let o = offset as usize;
            let dst = d
                .get_mut(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            dst.copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
    }

    const NS: usize = 512;
    const BS: u32 = 512;

    /// An empty extents-style tree (10-byte fixed keys) with `nodes` nodes
    /// in a device of `blocks` 512-byte blocks; the file starts at block 0.
    fn empty_tree(nodes: u32, blocks: u32) -> (Store, Tree) {
        let dev = Arc::new(MemDev(Mutex::new(vec![0u8; blocks as usize * BS as usize])));
        let store = Store::new(dev, 512);
        let mut h = vec![0u8; 106];
        h[18..20].copy_from_slice(&(NS as u16).to_be_bytes());
        h[20..22].copy_from_slice(&10u16.to_be_bytes());
        h[22..26].copy_from_slice(&nodes.to_be_bytes());
        h[26..30].copy_from_slice(&(nodes - 1).to_be_bytes());
        h[38..42].copy_from_slice(&ATTR_BIG_KEYS.to_be_bytes());
        let mut map = vec![0u8; NS - 256];
        map[0] = 0x80;
        let node0 = NodeBuf {
            flink: 0,
            blink: 0,
            kind: KIND_HEADER,
            height: 0,
            recs: vec![h, vec![0u8; 128], map],
        };
        store.write_meta(0, &node0.to_bytes(NS).unwrap()).unwrap();
        let tree = Tree {
            kind: TreeKind::Extents,
            node_size: NS as u32,
            max_key_len: 10,
            var_index_keys: false,
            case_sensitive: false,
            block_size: BS,
            extents: vec![Extent {
                start: 0,
                count: nodes,
            }],
        };
        (store, tree)
    }

    fn key(i: u32) -> Vec<u8> {
        let mut k = vec![0u8, 0];
        k.extend_from_slice(&i.to_be_bytes());
        k.extend_from_slice(&0u32.to_be_bytes());
        k
    }

    fn data(i: u32) -> Vec<u8> {
        let mut d = vec![0u8; 64];
        d[..4].copy_from_slice(&i.to_be_bytes());
        d
    }

    /// Walk the whole tree checking every invariant; returns the keys.
    pub fn check_tree(store: &Store, t: &Tree) -> Vec<u32> {
        t.verify(store).unwrap();
        let h = t.header(store).unwrap();
        let used = t.used_nodes(store).unwrap();
        let mut reached = vec![0u32];
        let mut keys = Vec::new();
        if h.root == 0 {
            assert_eq!(h.depth, 0);
            assert_eq!(h.leaf_records, 0);
            assert_eq!(used, vec![0], "only the header in use");
            return keys;
        }
        // Level by level from the root.
        let mut level = vec![h.root];
        let mut height = h.depth;
        while !level.is_empty() {
            let mut next = Vec::new();
            let mut prev = 0u32;
            for (i, &n) in level.iter().enumerate() {
                reached.push(n);
                let node = t.read_node(store, &h, n).unwrap();
                assert_eq!(u16::from(node.height), height, "height of {n}");
                assert!(!node.recs.is_empty(), "empty node {n}");
                assert_eq!(node.blink, prev, "blink of {n}");
                let expect_flink = level.get(i + 1).copied().unwrap_or(0);
                assert_eq!(node.flink, expect_flink, "flink of {n}");
                prev = n;
                for w in node.recs.windows(2) {
                    let o = t.cmp_keys(t.rec_key(&w[0]).unwrap(), t.rec_key(&w[1]).unwrap());
                    assert_eq!(o.unwrap(), Ordering::Less, "order in {n}");
                }
                if height > 1 {
                    assert_eq!(node.kind, KIND_INDEX);
                    for r in &node.recs {
                        let c = t.child(r).unwrap();
                        let child = t.read_node(store, &h, c).unwrap();
                        assert_eq!(
                            t.rec_key(r).unwrap(),
                            t.first_key(&child).unwrap(),
                            "index key for {c}"
                        );
                        next.push(c);
                    }
                } else {
                    assert_eq!(node.kind, KIND_LEAF);
                    for r in &node.recs {
                        keys.push(be_u32(t.rec_key(r).unwrap(), 2).unwrap());
                    }
                }
            }
            if height == 1 {
                assert_eq!(h.first_leaf, level[0]);
                assert_eq!(h.last_leaf, *level.last().unwrap());
            }
            level = next;
            height -= 1;
        }
        assert_eq!(height, 0);
        assert_eq!(h.leaf_records as usize, keys.len());
        // Map nodes are in use too.
        let mut m = t.read_raw(store, 0).unwrap();
        loop {
            let f = be_u32(&m, 0).unwrap();
            if f == 0 {
                break;
            }
            reached.push(f);
            m = t.read_raw(store, f).unwrap();
        }
        reached.sort_unstable();
        assert_eq!(reached, used, "map bits match reachable nodes");
        for n in 1..h.total_nodes {
            if !used.contains(&n) {
                assert!(
                    t.read_raw(store, n).unwrap().iter().all(|&b| b == 0),
                    "free node {n} not zeroed"
                );
            }
        }
        keys
    }

    #[test]
    fn insert_splits_and_grows_index_levels_then_shrinks_on_delete() {
        let (store, t) = empty_tree(2000, 2000);
        // Interleaved order exercises inserts at the front, middle and end.
        let order: Vec<u32> = (0..1500u32).map(|i| (i * 7919) % 1500).collect();
        for (n, &i) in order.iter().enumerate() {
            t.insert(&store, &key(i), &data(i)).unwrap();
            if n % 250 == 0 {
                check_tree(&store, &t);
            }
        }
        let keys = check_tree(&store, &t);
        assert_eq!(keys, (0..1500).collect::<Vec<_>>());
        let h = t.header(&store).unwrap();
        assert!(h.depth >= 3, "depth {}", h.depth);
        assert!(matches!(
            t.insert(&store, &key(5), &data(5)),
            Err(Error::AlreadyExists)
        ));
        let (_, d) = t.find(&store, &key(777)).unwrap().unwrap();
        assert_eq!(d, data(777));
        // Delete most records: nodes merge and index levels go away.
        for (n, &i) in order.iter().enumerate().take(1490) {
            t.delete(&store, &key(i)).unwrap();
            if n % 250 == 0 {
                check_tree(&store, &t);
            }
        }
        let keys = check_tree(&store, &t);
        assert_eq!(keys.len(), 10);
        assert!(t.header(&store).unwrap().depth <= 2);
        assert!(matches!(
            t.delete(&store, &key(order[0])),
            Err(Error::NotFound)
        ));
        for &i in &order[1490..] {
            t.delete(&store, &key(i)).unwrap();
        }
        check_tree(&store, &t);
        let h = t.header(&store).unwrap();
        assert_eq!((h.root, h.depth, h.free_nodes), (0, 0, 1999));
    }

    #[test]
    fn replace_changes_size_and_scan_walks_leaves() {
        let (store, t) = empty_tree(400, 400);
        for i in 0..300 {
            t.insert(&store, &key(i), &data(i)).unwrap();
        }
        t.replace(&store, &key(10), &[1u8; 8]).unwrap();
        t.replace(&store, &key(11), &[2u8; 200]).unwrap();
        t.replace(&store, &key(12), &data(99)).unwrap();
        check_tree(&store, &t);
        assert_eq!(t.find(&store, &key(10)).unwrap().unwrap().1, vec![1u8; 8]);
        assert_eq!(t.find(&store, &key(11)).unwrap().unwrap().1, vec![2u8; 200]);
        assert_eq!(t.find(&store, &key(12)).unwrap().unwrap().1, data(99));
        let mut seen = Vec::new();
        t.scan_from(&store, &key(250), &mut |k, _| {
            seen.push(be_u32(k, 2)?);
            Ok(seen.len() < 20)
        })
        .unwrap();
        assert_eq!(seen, (250..270).collect::<Vec<_>>());
    }

    #[test]
    fn growing_past_the_header_map_adds_map_nodes() {
        // Header map of a 512-byte node covers 256 * 8 = 2048 nodes.
        let (store, mut t) = empty_tree(16, 6000);
        let mut next_block = 16u32;
        let big = |i: u32| {
            let mut d = data(i);
            d.resize(200, 7);
            d
        };
        for i in 0..5000u32 {
            let h = t.header(&store).unwrap();
            if h.free_nodes < t.nodes_for_insert(&store).unwrap() {
                let add = 512;
                t.add_space(
                    &store,
                    &[Extent {
                        start: next_block,
                        count: add,
                    }],
                )
                .unwrap();
                next_block += add;
            }
            t.insert(&store, &key(i), &big(i)).unwrap();
        }
        let keys = check_tree(&store, &t);
        assert_eq!(keys.len(), 5000);
        let h = t.header(&store).unwrap();
        assert!(h.total_nodes > 2048, "{}", h.total_nodes);
        let m = t.read_raw(&store, 0).unwrap();
        assert_ne!(be_u32(&m, 0).unwrap(), 0, "a map node is chained");
        // Commit and reread through a fresh store to be sure it is on "disk".
        store.finish_op();
        let units = store.pending_units();
        store.write_in_place(&units).unwrap();
        store.clear_pending();
        check_tree(&store, &t);
    }

    #[test]
    fn one_large_growth_adds_several_map_nodes() {
        // 2048 bits in the header map, 3936 per 512-byte map node: growing
        // to 7000 nodes at once needs two map nodes.
        let (store, mut t) = empty_tree(16, 7000);
        t.add_space(
            &store,
            &[Extent {
                start: 16,
                count: 6984,
            }],
        )
        .unwrap();
        let h = t.header(&store).unwrap();
        assert_eq!(h.total_nodes, 7000);
        assert_eq!(h.free_nodes, 7000 - 3);
        for i in 0..50 {
            t.insert(&store, &key(i), &data(i)).unwrap();
        }
        assert_eq!(check_tree(&store, &t).len(), 50);
    }
}
