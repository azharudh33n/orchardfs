//! A small, independent HFS+ invariant checker (a subset of what
//! `fsck_hfs` enforces; list from `org/research/hfs-write.md`).
//!
//! It reads the raw volume (no journal replay), so run it on a volume that
//! was unmounted cleanly or synced in safe mode. It exists so that writer
//! bugs show up in `cargo test` on any OS, before the macOS oracle runs.
//! It is written from TN1150 and does not share code with the reader.
//!
//! Checked:
//! * volume header: signature and version, unmounted / inconsistent bits,
//!   journaled bit unchanged, `lastMountedVersion` not `FSK!`, file and
//!   folder counts, `nextCatalogID`, `freeBlocks`, encodings bitmap;
//!   alternate header signature, block size, block count, create date;
//! * journal (clean volumes): info block flags, header magic, empty;
//! * every B-tree: header fields (depth, root, leaf records, first and last
//!   leaf, free nodes), node map, free nodes zero-filled, node kinds and
//!   heights, record offsets, key order inside and across nodes, index keys
//!   equal to the first key of the child, sibling links, key length limit,
//!   extents aligned to the node size;
//! * catalog: thread records (present, matching, exact length), valence,
//!   HFSX folder counts, folder flags, names, user CNIDs >= 16, fork block
//!   totals and logical sizes, attribute and security flags, hard-link
//!   counts;
//! * allocation bitmap: equal to the union of all extents (special files,
//!   catalog forks, attribute forks, reserved first and last blocks), no
//!   extent overlaps.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use fs_mac_unicode::hfs_unicode::case_fold;
use orchardfs_vfs::BlockDevice;

use crate::target::Image;

const MAX_REPORT: usize = 20;

/// What the checker expects of the volume state.
#[derive(Debug, Clone, Copy)]
pub struct Expect {
    /// Unmounted bit set, inconsistent bit clear, journal empty.
    pub require_clean: bool,
    /// The journaled bit must have this value (writers must not change it).
    pub journaled: bool,
}

impl Expect {
    /// After a clean unmount.
    pub fn clean(image: &Image) -> Self {
        Self {
            require_clean: true,
            journaled: image.journaled,
        }
    }

    /// After `sync` while mounted (safe mode).
    pub fn synced(image: &Image) -> Self {
        Self {
            require_clean: false,
            journaled: image.journaled,
        }
    }
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

#[derive(Debug, Clone, Copy, Default)]
struct Fork {
    logical: u64,
    total_blocks: u32,
    ext: [(u32, u32); 8],
}

fn fork_at(b: &[u8], o: usize) -> Fork {
    let mut ext = [(0, 0); 8];
    for (i, e) in ext.iter_mut().enumerate() {
        *e = (be32(b, o + 16 + 8 * i), be32(b, o + 20 + 8 * i));
    }
    Fork {
        logical: be64(b, o),
        total_blocks: be32(b, o + 12),
        ext,
    }
}

struct Report(Vec<String>);

impl Report {
    fn err(&mut self, m: impl Into<String>) {
        if self.0.len() < MAX_REPORT {
            self.0.push(m.into());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreeKind {
    Extents,
    Catalog { binary: bool },
    Attributes,
}

fn name_cmp(a: &[u8], b: &[u8], binary: bool) -> Ordering {
    let units = |x: &[u8]| -> Vec<u16> {
        x.chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    };
    let (a, b) = (units(a), units(b));
    if binary {
        a.cmp(&b)
    } else {
        let f = |v: Vec<u16>| -> Vec<u16> {
            v.into_iter().map(case_fold).filter(|&u| u != 0).collect()
        };
        f(a).cmp(&f(b))
    }
}

/// Compare two keys (bytes after the key length field).
fn key_cmp(kind: TreeKind, a: &[u8], b: &[u8]) -> Option<Ordering> {
    match kind {
        TreeKind::Extents => {
            if a.len() < 10 || b.len() < 10 {
                return None;
            }
            let k = |x: &[u8]| (be32(x, 2), x[0], be32(x, 6));
            Some(k(a).cmp(&k(b)))
        }
        TreeKind::Catalog { binary } => {
            fn parts(x: &[u8]) -> Option<(u32, &[u8])> {
                let n = usize::from(be16(x, 4));
                Some((be32(x, 0), x.get(6..6 + 2 * n)?))
            }
            if a.len() < 6 || b.len() < 6 {
                return None;
            }
            let (pa, na) = parts(a)?;
            let (pb, nb) = parts(b)?;
            Some(pa.cmp(&pb).then_with(|| name_cmp(na, nb, binary)))
        }
        TreeKind::Attributes => {
            fn parts(x: &[u8]) -> Option<(u32, &[u8], u32)> {
                let n = usize::from(be16(x, 10));
                Some((be32(x, 2), x.get(12..12 + 2 * n)?, be32(x, 6)))
            }
            if a.len() < 12 || b.len() < 12 {
                return None;
            }
            let (fa, na, sa) = parts(a)?;
            let (fb, nb, sb) = parts(b)?;
            Some(fa.cmp(&fb).then_with(|| na.cmp(nb)).then(sa.cmp(&sb)))
        }
    }
}

struct Leaf {
    key: Vec<u8>,
    data: Vec<u8>,
}

struct BTree {
    leaves: Vec<Leaf>,
}

fn node_records(node: &[u8]) -> Option<Vec<(usize, usize)>> {
    let size = node.len();
    let n = usize::from(be16(node, 10));
    if 14 + 2 * (n + 1) > size {
        return None;
    }
    let mut offs = Vec::with_capacity(n + 1);
    for i in 0..=n {
        offs.push(usize::from(be16(node, size - 2 * (i + 1))));
    }
    let mut prev = 14;
    for &o in &offs {
        if o < prev || o > size - 2 * (n + 1) {
            return None;
        }
        prev = o;
    }
    Some(offs.windows(2).map(|w| (w[0], w[1])).collect())
}

/// Check one B-tree held in `data` (the whole fork). Returns its leaf
/// records in order.
fn check_btree(
    name: &str,
    data: &[u8],
    kind: TreeKind,
    block_size: u32,
    journaled: bool,
    exts: &[(u32, u32)],
    r: &mut Report,
) -> Option<BTree> {
    if data.len() < 512 {
        r.err(format!("{name}: fork too small"));
        return None;
    }
    let h = &data[14..];
    let depth = be16(h, 0);
    let root = be32(h, 2);
    let leaf_records = be32(h, 6);
    let first_leaf = be32(h, 10);
    let last_leaf = be32(h, 14);
    let node_size = usize::from(be16(h, 18));
    let max_key = usize::from(be16(h, 20));
    let total = be32(h, 22) as usize;
    let free = be32(h, 26) as usize;
    let attributes = be32(h, 38);
    if !node_size.is_power_of_two() || node_size < 512 || data[8] != 1 {
        r.err(format!("{name}: bad header node"));
        return None;
    }
    if total * node_size != data.len() {
        r.err(format!(
            "{name}: totalNodes {total} x nodeSize {node_size} != fork size {}",
            data.len()
        ));
        return None;
    }
    if journaled && node_size > block_size as usize {
        let per = (node_size / block_size as usize) as u32;
        if exts.iter().any(|&(_, c)| c % per != 0) {
            r.err(format!(
                "{name}: extent not a multiple of the node size (E_BTreeSplitNode)"
            ));
        }
    }
    let node = |n: usize| &data[n * node_size..(n + 1) * node_size];
    // Map: header node record 2, then map nodes along the header's fLink.
    let mut map = Vec::new();
    let mut map_nodes = vec![0usize];
    match node_records(node(0)) {
        Some(recs) if recs.len() >= 3 => map.extend_from_slice(&node(0)[recs[2].0..recs[2].1]),
        _ => {
            r.err(format!("{name}: header node records"));
            return None;
        }
    }
    let mut next = be32(node(0), 0) as usize;
    while next != 0 {
        if next >= total || map_nodes.contains(&next) {
            r.err(format!("{name}: bad map node link {next}"));
            return None;
        }
        let m = node(next);
        if m[8] != 2 {
            r.err(format!(
                "{name}: node {next} in map chain is not a map node"
            ));
        }
        match node_records(m) {
            Some(recs) if !recs.is_empty() => map.extend_from_slice(&m[recs[0].0..recs[0].1]),
            _ => r.err(format!("{name}: map node {next} records")),
        }
        map_nodes.push(next);
        next = be32(m, 0) as usize;
    }
    let bit = |n: usize| map.get(n / 8).is_some_and(|b| b & (0x80 >> (n % 8)) != 0);
    if map.len() * 8 < total {
        r.err(format!(
            "{name}: node map covers {} nodes, tree has {total}",
            map.len() * 8
        ));
    }
    if (total..map.len() * 8).any(bit) {
        r.err(format!("{name}: node map has bits set past totalNodes"));
    }
    let used: HashSet<usize> = (0..total).filter(|&n| bit(n)).collect();
    if total - used.len() != free {
        r.err(format!(
            "{name}: freeNodes {free}, map says {}",
            total - used.len()
        ));
    }
    for n in (0..total).filter(|n| !used.contains(n)) {
        if node(n).iter().any(|&b| b != 0) {
            r.err(format!("{name}: free node {n} is not zero-filled"));
            break;
        }
    }
    let mut reached: HashSet<usize> = map_nodes.iter().copied().collect();
    let mut leaves = Vec::new();
    if depth == 0 {
        if root != 0 || leaf_records != 0 || first_leaf != 0 || last_leaf != 0 {
            r.err(format!("{name}: empty tree with root/leaf fields set"));
        }
    } else {
        // Walk level by level from the root.
        let mut level = vec![(root as usize, None::<Vec<u8>>)];
        let mut height = depth;
        while !level.is_empty() {
            let mut below = Vec::new();
            let nums: Vec<usize> = level.iter().map(|x| x.0).collect();
            for (i, (n, parent_key)) in level.iter().enumerate() {
                let n = *n;
                if n >= total || !reached.insert(n) {
                    r.err(format!("{name}: node {n} out of range or reached twice"));
                    return None;
                }
                if !used.contains(&n) {
                    r.err(format!("{name}: node {n} in use but free in the map"));
                }
                let nd = node(n);
                let want_kind: u8 = if height == 1 { 0xFF } else { 0 };
                if nd[8] != want_kind || u16::from(nd[9]) != height {
                    r.err(format!("{name}: node {n} kind {} height {}, expected kind {want_kind} height {height}", nd[8], nd[9]));
                    return None;
                }
                let flink = be32(nd, 0) as usize;
                let blink = be32(nd, 4) as usize;
                let want_f = nums.get(i + 1).copied().unwrap_or(0);
                let want_b = if i == 0 { 0 } else { nums[i - 1] };
                if flink != want_f || blink != want_b {
                    r.err(format!("{name}: node {n} sibling links {blink}/{flink}, expected {want_b}/{want_f}"));
                }
                let Some(recs) = node_records(nd) else {
                    r.err(format!("{name}: node {n} record offsets"));
                    return None;
                };
                if recs.is_empty() {
                    r.err(format!("{name}: node {n} has no records"));
                    continue;
                }
                let mut prev_key: Option<Vec<u8>> = None;
                for (ri, &(a, b)) in recs.iter().enumerate() {
                    let rec = &nd[a..b];
                    if rec.len() < 2 {
                        r.err(format!("{name}: node {n} record {ri} too short"));
                        return None;
                    }
                    let klen = usize::from(be16(rec, 0));
                    if klen > max_key {
                        r.err(format!(
                            "{name}: node {n} key length {klen} > max {max_key}"
                        ));
                    }
                    let kspan = if height > 1 && attributes & 4 == 0 {
                        max_key
                    } else {
                        klen
                    };
                    if 2 + kspan > rec.len() {
                        r.err(format!("{name}: node {n} record {ri} key overruns"));
                        return None;
                    }
                    let key = rec[2..2 + klen.min(rec.len() - 2)].to_vec();
                    let rest = &rec[2 + kspan..];
                    if let Some(p) = &prev_key {
                        if key_cmp(kind, p, &key) != Some(Ordering::Less) {
                            r.err(format!(
                                "{name}: node {n} keys not ascending at record {ri}"
                            ));
                        }
                    } else if let Some(pk) = parent_key {
                        if key_cmp(kind, pk, &key) != Some(Ordering::Equal) {
                            r.err(format!(
                                "{name}: index key does not equal first key of node {n}"
                            ));
                        }
                    }
                    prev_key = Some(key.clone());
                    if height > 1 {
                        if rest.len() < 4 {
                            r.err(format!("{name}: node {n} index record without child"));
                            return None;
                        }
                        below.push((be32(rest, 0) as usize, Some(key)));
                    } else {
                        leaves.push(Leaf {
                            key,
                            data: rest.to_vec(),
                        });
                    }
                }
            }
            if height == 1 {
                if nums.first().copied() != Some(first_leaf as usize)
                    || nums.last().copied() != Some(last_leaf as usize)
                {
                    r.err(format!(
                        "{name}: first/last leaf {first_leaf}/{last_leaf}, tree has {:?}/{:?}",
                        nums.first(),
                        nums.last()
                    ));
                }
                break;
            }
            level = below;
            height -= 1;
        }
        if leaves.len() != leaf_records as usize {
            r.err(format!(
                "{name}: leafRecords {leaf_records}, tree has {}",
                leaves.len()
            ));
        }
        for w in leaves.windows(2) {
            if key_cmp(kind, &w[0].key, &w[1].key) != Some(Ordering::Less) {
                r.err(format!("{name}: leaf keys not ascending across nodes"));
                break;
            }
        }
    }
    let orphans: Vec<usize> = used
        .iter()
        .copied()
        .filter(|n| !reached.contains(n))
        .take(5)
        .collect();
    if !orphans.is_empty() {
        r.err(format!(
            "{name}: nodes marked used but not in the tree: {orphans:?}"
        ));
    }
    Some(BTree { leaves })
}

struct Vol<'a> {
    dev: &'a dyn BlockDevice,
    bs: u64,
}

impl Vol<'_> {
    fn read_extents(&self, exts: &[(u32, u32)], logical: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(logical as usize);
        for &(s, c) in exts {
            if out.len() as u64 >= logical {
                break;
            }
            let mut buf = vec![0u8; (u64::from(c) * self.bs) as usize];
            self.dev
                .read_exact_at(u64::from(s) * self.bs, &mut buf)
                .ok()?;
            out.extend_from_slice(&buf);
        }
        if (out.len() as u64) < logical {
            return None;
        }
        out.truncate(logical as usize);
        Some(out)
    }
}

/// Overflow extents by (fileID, forkType): (file-relative start, extents).
type Overflow = BTreeMap<(u32, u8), Vec<(u32, [(u32, u32); 8])>>;

fn overflow_of(tree: &BTree) -> Overflow {
    let mut out: Overflow = BTreeMap::new();
    for l in &tree.leaves {
        if l.key.len() < 10 || l.data.len() < 64 {
            continue;
        }
        let mut ext = [(0, 0); 8];
        for (i, e) in ext.iter_mut().enumerate() {
            *e = (be32(&l.data, 8 * i), be32(&l.data, 8 * i + 4));
        }
        out.entry((be32(&l.key, 2), l.key[0]))
            .or_default()
            .push((be32(&l.key, 6), ext));
    }
    out
}

/// All extents of a fork, checked against its block total.
fn fork_extents(
    what: &str,
    id: u32,
    fork_type: u8,
    f: &Fork,
    ovf: &Overflow,
    bs: u64,
    r: &mut Report,
) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = f.ext.iter().copied().filter(|e| e.1 > 0).collect();
    let mut blocks: u64 = out.iter().map(|e| u64::from(e.1)).sum();
    if let Some(recs) = ovf.get(&(id, fork_type)) {
        for (start, ext) in recs {
            if u64::from(*start) != blocks {
                r.err(format!("{what}: overflow record starts at block {start}, fork has {blocks} blocks before it"));
            }
            for e in ext.iter().filter(|e| e.1 > 0) {
                out.push(*e);
                blocks += u64::from(e.1);
            }
        }
    }
    if blocks != u64::from(f.total_blocks) {
        r.err(format!(
            "{what}: totalBlocks {}, extents hold {blocks}",
            f.total_blocks
        ));
    }
    if f.logical > blocks * bs {
        r.err(format!(
            "{what}: logical size {} > allocated {}",
            f.logical,
            blocks * bs
        ));
    }
    out
}

/// B-tree shape figures, to show which code paths a test reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub catalog_depth: u16,
    pub catalog_leaf_records: u32,
    pub catalog_used_nodes: u32,
    /// Extents overflow records (files with more than 8 extents).
    pub overflow_records: u32,
}

/// Header-node figures of the catalog and extents B-trees.
pub fn shape(dev: &dyn BlockDevice) -> Option<Shape> {
    let mut vh = [0u8; 512];
    dev.read_exact_at(1024, &mut vh).ok()?;
    let bs = u64::from(be32(&vh, 40));
    let header = |fork_off: usize| -> Option<[u8; 64]> {
        let mut h = [0u8; 64];
        dev.read_exact_at(u64::from(be32(&vh, fork_off + 16)) * bs + 14, &mut h)
            .ok()?;
        Some(h)
    };
    let cat = header(272)?;
    let ext = header(192)?;
    Some(Shape {
        catalog_depth: be16(&cat, 0),
        catalog_leaf_records: be32(&cat, 6),
        catalog_used_nodes: be32(&cat, 22) - be32(&cat, 26),
        overflow_records: be32(&ext, 6),
    })
}

/// Run every check. Returns the problems found (empty: OK).
pub fn check(dev: &dyn BlockDevice, want: &Expect) -> Vec<String> {
    let mut r = Report(Vec::new());
    check_inner(dev, want, &mut r);
    r.0
}

fn check_inner(dev: &dyn BlockDevice, want: &Expect, r: &mut Report) {
    let mut vh = [0u8; 512];
    if dev.read_exact_at(1024, &mut vh).is_err() {
        r.err("volume header unreadable");
        return;
    }
    let hfsx = &vh[..2] == b"HX";
    if !(&vh[..2] == b"H+" && be16(&vh, 2) == 4 || hfsx && be16(&vh, 2) == 5) {
        r.err("volume header signature/version");
        return;
    }
    let attrs = be32(&vh, 4);
    let lmv = &vh[8..12];
    let bs = u64::from(be32(&vh, 40));
    let total_blocks = be32(&vh, 44);
    let free_blocks = be32(&vh, 48);
    if !bs.is_power_of_two() || bs < 512 || u64::from(total_blocks) * bs > dev.size() {
        r.err("block size / total blocks");
        return;
    }
    if lmv == b"FSK!" {
        r.err("lastMountedVersion is FSK! (journal could not be opened)");
    }
    if want.require_clean && (attrs & (1 << 8) == 0 || attrs & (1 << 14) != 0) {
        r.err(format!(
            "not marked cleanly unmounted (attributes {attrs:#x})"
        ));
    }
    if (attrs & (1 << 13) != 0) != want.journaled {
        r.err(format!("journaled bit changed (attributes {attrs:#x})"));
    }
    // Alternate volume header.
    let mut avh = [0u8; 512];
    if dev.read_exact_at(dev.size() - 1024, &mut avh).is_err()
        || avh[..2] != vh[..2]
        || be32(&avh, 16) != be32(&vh, 16)
        || be32(&avh, 40) != be32(&vh, 40)
        || be32(&avh, 44) != total_blocks
    {
        r.err("alternate volume header missing or differs (signature, createDate, block size or count)");
    }
    let vol = Vol { dev, bs };
    let alloc = fork_at(&vh, 112);
    let ext_f = fork_at(&vh, 192);
    let cat_f = fork_at(&vh, 272);
    let attr_f = fork_at(&vh, 352);
    let startup = fork_at(&vh, 432);

    let ext_inline: Vec<(u32, u32)> = ext_f.ext.iter().copied().filter(|e| e.1 > 0).collect();
    let Some(ext_data) = vol.read_extents(&ext_inline, ext_f.logical) else {
        r.err("extents file unreadable");
        return;
    };
    let jn = want.journaled;
    let Some(ext_tree) = check_btree(
        "extents",
        &ext_data,
        TreeKind::Extents,
        bs as u32,
        jn,
        &ext_inline,
        r,
    ) else {
        return;
    };
    let ovf = overflow_of(&ext_tree);
    let mut used: Vec<(String, Vec<(u32, u32)>)> = Vec::new();
    used.push((
        "extents file".into(),
        fork_extents("extents file", 3, 0, &ext_f, &BTreeMap::new(), bs, r),
    ));
    let cat_exts = fork_extents("catalog file", 4, 0, &cat_f, &ovf, bs, r);
    let alloc_exts = fork_extents("allocation file", 6, 0, &alloc, &ovf, bs, r);
    let attr_exts = fork_extents("attributes file", 8, 0, &attr_f, &ovf, bs, r);
    let startup_exts = fork_extents("startup file", 7, 0, &startup, &ovf, bs, r);
    used.push(("catalog file".into(), cat_exts.clone()));
    used.push(("allocation file".into(), alloc_exts.clone()));
    used.push(("attributes file".into(), attr_exts.clone()));
    used.push(("startup file".into(), startup_exts));

    let binary = hfsx && {
        // keyCompareType of the catalog header.
        let mut hdr = [0u8; 64];
        cat_exts
            .first()
            .is_some_and(|e| dev.read_exact_at(u64::from(e.0) * bs, &mut hdr).is_ok())
            && hdr[14 + 37] == 0xBC
    };
    let Some(cat_data) = vol.read_extents(&cat_exts, cat_f.logical) else {
        r.err("catalog file unreadable");
        return;
    };
    let Some(cat) = check_btree(
        "catalog",
        &cat_data,
        TreeKind::Catalog { binary },
        bs as u32,
        jn,
        &cat_exts,
        r,
    ) else {
        return;
    };
    // Attributes: fileIDs with records, security attributes, fork extents.
    let mut attr_ids: HashSet<u32> = HashSet::new();
    let mut sec_ids: HashSet<u32> = HashSet::new();
    if attr_f.total_blocks > 0 {
        match vol.read_extents(&attr_exts, attr_f.logical) {
            None => r.err("attributes file unreadable"),
            Some(d) => {
                if let Some(t) = check_btree(
                    "attributes",
                    &d,
                    TreeKind::Attributes,
                    bs as u32,
                    jn,
                    &attr_exts,
                    r,
                ) {
                    for l in &t.leaves {
                        if l.key.len() < 12 || l.data.len() < 4 {
                            continue;
                        }
                        let id = be32(&l.key, 2);
                        attr_ids.insert(id);
                        let n = usize::from(be16(&l.key, 10));
                        let name: Vec<u16> = l.key[12..12 + 2 * n.min((l.key.len() - 12) / 2)]
                            .chunks_exact(2)
                            .map(|c| u16::from_be_bytes([c[0], c[1]]))
                            .collect();
                        if String::from_utf16_lossy(&name) == "com.apple.system.Security" {
                            sec_ids.insert(id);
                        }
                        let ty = be32(&l.data, 0);
                        let mut push = |o: usize| {
                            let ext: Vec<(u32, u32)> = (0..8)
                                .filter_map(|i| {
                                    let e =
                                        (be32(&l.data, o + 8 * i), be32(&l.data, o + 8 * i + 4));
                                    (e.1 > 0).then_some(e)
                                })
                                .collect();
                            used.push((format!("attribute fork of {id}"), ext));
                        };
                        match ty {
                            // Inline data, fork data, overflow extents.
                            0x10 => {}
                            0x20 if l.data.len() >= 8 + 80 => push(8 + 16),
                            0x30 if l.data.len() >= 8 + 64 => push(8),
                            _ => r.err(format!("attributes: unknown record type {ty:#x} for {id}")),
                        }
                    }
                }
            }
        }
    }
    check_catalog(&cat, &vh, hfsx, bs, &ovf, &attr_ids, &sec_ids, &mut used, r);
    if want.require_clean && attrs & (1 << 13) != 0 {
        check_journal(dev, &vh, bs, r);
    }
    check_bitmap(
        &vol,
        &alloc_exts,
        alloc.logical,
        total_blocks,
        free_blocks,
        &used,
        r,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_catalog(
    cat: &BTree,
    vh: &[u8],
    hfsx: bool,
    bs: u64,
    ovf: &Overflow,
    attr_ids: &HashSet<u32>,
    sec_ids: &HashSet<u32>,
    used: &mut Vec<(String, Vec<(u32, u32)>)>,
    r: &mut Report,
) {
    // cnid -> (parent, name bytes, is_folder)
    let mut recs: HashMap<u32, (u32, Vec<u8>, bool)> = HashMap::new();
    let mut threads: HashMap<u32, (u32, Vec<u8>, bool)> = HashMap::new();
    let mut children: HashMap<u32, (u32, u32)> = HashMap::new(); // parent -> (all, folders)
    let mut folders: Vec<(u32, u16, u32, u32)> = Vec::new(); // id, flags, valence, folderCount
    let (mut nfiles, mut nfolders) = (0u32, 0u32);
    let mut max_id = 0u32;
    let mut encodings = 0u64;
    let mut links: HashMap<u32, u32> = HashMap::new();
    let mut inodes: Vec<(u32, u32, String)> = Vec::new(); // iNode num, linkCount, name
    for l in &cat.leaves {
        if l.key.len() < 6 || l.data.len() < 2 {
            r.err("catalog: short record");
            continue;
        }
        let parent = be32(&l.key, 0);
        let nlen = usize::from(be16(&l.key, 4));
        let name = l.key.get(6..6 + 2 * nlen).unwrap_or(&[]).to_vec();
        let ty = be16(&l.data, 0);
        match ty {
            1 | 2 => {
                let folder = ty == 1;
                let need = if folder { 88 } else { 248 };
                if l.data.len() < need {
                    r.err(format!(
                        "catalog: record of {parent}/{nlen} units too short"
                    ));
                    continue;
                }
                let d = &l.data;
                let flags = be16(d, 2);
                let id = be32(d, 8);
                let units: Vec<u16> = name
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                if nlen == 0 || nlen > 255 || units == [0x2E] || units == [0x2E, 0x2E] {
                    r.err(format!("catalog: bad name for CNID {id}"));
                }
                if id < 16 && id != 2 {
                    r.err(format!("catalog: user record with CNID {id} < 16"));
                }
                max_id = max_id.max(id);
                let enc = be32(d, 80);
                if enc & 0x7F < 64 {
                    encodings |= 1 << (enc & 0x7F);
                }
                if recs.insert(id, (parent, name.clone(), folder)).is_some() {
                    r.err(format!("catalog: CNID {id} used twice"));
                }
                let c = children.entry(parent).or_default();
                c.0 += 1;
                if folder {
                    c.1 += 1;
                    nfolders += 1;
                    if flags & 0x3 != 0 {
                        r.err(format!("catalog: folder {id} has flags {flags:#x}"));
                    }
                    folders.push((id, flags, be32(d, 4), be32(d, 84)));
                } else {
                    nfiles += 1;
                    for (fo, ft, what) in [(88usize, 0u8, "data"), (168, 0xFF, "resource")] {
                        let f = fork_at(d, fo);
                        let exts =
                            fork_extents(&format!("{what} fork of {id}"), id, ft, &f, ovf, bs, r);
                        used.push((format!("{what} fork of {id}"), exts));
                    }
                    if &d[48..52] == b"hlnk" && &d[52..56] == b"hfs+" {
                        *links.entry(be32(d, 44)).or_default() += 1;
                        if flags & 0x20 == 0 {
                            r.err(format!(
                                "catalog: hard link {id} without kHFSHasLinkChainMask"
                            ));
                        }
                    }
                    let s = String::from_utf16_lossy(&units);
                    if let Some(num) = s.strip_prefix("iNode").and_then(|n| n.parse::<u32>().ok()) {
                        inodes.push((num, be32(d, 44), s));
                    }
                }
                let has_attr = attr_ids.contains(&id);
                if (flags & 0x4 != 0) != has_attr {
                    r.err(format!("catalog: CNID {id} kHFSHasAttributesMask {} but attribute records {has_attr}", flags & 0x4 != 0));
                }
                let has_sec = sec_ids.contains(&id);
                if (flags & 0x8 != 0) != has_sec {
                    r.err(format!("catalog: CNID {id} kHFSHasSecurityMask mismatch"));
                }
            }
            3 | 4 => {
                if nlen != 0 {
                    r.err(format!("catalog: thread record key of {parent} has a name"));
                }
                if l.data.len() < 10 {
                    r.err(format!("catalog: thread of {parent} too short"));
                    continue;
                }
                let tlen = usize::from(be16(&l.data, 8));
                if l.data.len() != 10 + 2 * tlen {
                    r.err(format!(
                        "catalog: thread of {parent} is {} bytes, expected {}",
                        l.data.len(),
                        10 + 2 * tlen
                    ));
                }
                let tname = l.data.get(10..10 + 2 * tlen).unwrap_or(&[]).to_vec();
                threads.insert(parent, (be32(&l.data, 4), tname, ty == 3));
            }
            other => r.err(format!("catalog: unknown record type {other}")),
        }
    }
    for (id, (parent, name, folder)) in &recs {
        match threads.get(id) {
            Some((tp, tn, tf)) if tp == parent && tn == name && tf == folder => {}
            Some(_) => r.err(format!(
                "catalog: thread of CNID {id} does not match its record"
            )),
            None => r.err(format!("catalog: CNID {id} has no thread record")),
        }
    }
    for id in threads.keys() {
        if !recs.contains_key(id) {
            r.err(format!("catalog: thread of CNID {id} without a record"));
        }
    }
    for (id, flags, valence, folder_count) in folders {
        let (all, subfolders) = children.get(&id).copied().unwrap_or_default();
        if valence != all {
            r.err(format!(
                "catalog: folder {id} valence {valence}, has {all} children"
            ));
        }
        if hfsx && flags & 0x10 == 0 {
            r.err(format!(
                "catalog: HFSX folder {id} without kHFSHasFolderCountMask"
            ));
        }
        if flags & 0x10 != 0 && folder_count != subfolders {
            r.err(format!(
                "catalog: folder {id} folderCount {folder_count}, has {subfolders} subfolders"
            ));
        }
    }
    if be32(vh, 32) != nfiles {
        r.err(format!(
            "volume header fileCount {}, catalog has {nfiles}",
            be32(vh, 32)
        ));
    }
    if be32(vh, 36) != nfolders.saturating_sub(1) {
        r.err(format!(
            "volume header folderCount {}, catalog has {}",
            be32(vh, 36),
            nfolders.saturating_sub(1)
        ));
    }
    if be32(vh, 4) & (1 << 12) == 0 && be32(vh, 64) <= max_id {
        r.err(format!(
            "nextCatalogID {} <= largest CNID {max_id}",
            be32(vh, 64)
        ));
    }
    if be64(vh, 72) & encodings != encodings {
        r.err(format!(
            "encodingsBitmap {:#x} misses {:#x}",
            be64(vh, 72),
            encodings & !be64(vh, 72)
        ));
    }
    for (num, count, name) in inodes {
        let have = links.get(&num).copied().unwrap_or(0);
        if count != have {
            r.err(format!(
                "hard link inode {name}: linkCount {count}, {have} links point to it"
            ));
        }
    }
}

fn check_journal(dev: &dyn BlockDevice, vh: &[u8], bs: u64, r: &mut Report) {
    let jib_block = u64::from(be32(vh, 12));
    let mut jib = [0u8; 52];
    if dev.read_exact_at(jib_block * bs, &mut jib).is_err() {
        r.err("journal info block unreadable");
        return;
    }
    let flags = be32(&jib, 0);
    if flags != 1 {
        r.err(format!(
            "journal info block flags {flags:#x}, expected kJIJournalInFS only"
        ));
        return;
    }
    let off = be64(&jib, 36);
    let mut jh = [0u8; 48];
    if dev.read_exact_at(off, &mut jh).is_err() {
        r.err("journal header unreadable");
        return;
    }
    let le = u32::from_le_bytes(jh[0..4].try_into().unwrap()) == 0x4A4E_4C78;
    let be = be32(&jh, 0) == 0x4A4E_4C78;
    if !le && !be {
        r.err("journal header magic");
        return;
    }
    let u64_at = |o: usize| {
        let b: [u8; 8] = jh[o..o + 8].try_into().unwrap();
        if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };
    if u64_at(8) != u64_at(16) {
        r.err(format!(
            "journal not empty after clean unmount (start {}, end {})",
            u64_at(8),
            u64_at(16)
        ));
    }
}

fn check_bitmap(
    vol: &Vol,
    alloc_exts: &[(u32, u32)],
    alloc_len: u64,
    total_blocks: u32,
    free_blocks: u32,
    used: &[(String, Vec<(u32, u32)>)],
    r: &mut Report,
) {
    let Some(bitmap) = vol.read_extents(alloc_exts, alloc_len) else {
        r.err("allocation file unreadable");
        return;
    };
    let total = total_blocks as usize;
    if bitmap.len() * 8 < total {
        r.err("allocation file smaller than the volume");
        return;
    }
    let bit = |n: usize| bitmap[n / 8] & (0x80 >> (n % 8)) != 0;
    let zeros = (0..total).filter(|&n| !bit(n)).count();
    if zeros != free_blocks as usize {
        r.err(format!("freeBlocks {free_blocks}, bitmap has {zeros} free"));
    }
    let mut owner: Vec<u32> = vec![u32::MAX; total];
    let mut names: Vec<String> = Vec::new();
    let mut mark = |s: usize, c: usize, who: &str, owner: &mut Vec<u32>, r: &mut Report| {
        let idx = names.iter().position(|n| n == who).unwrap_or_else(|| {
            names.push(who.to_string());
            names.len() - 1
        }) as u32;
        for b in s..s + c {
            if b >= total {
                r.err(format!("{who}: extent past the end of the volume"));
                return;
            }
            if owner[b] != u32::MAX && owner[b] != idx {
                r.err(format!(
                    "block {b} used by {} and {who} (overlapping extents)",
                    names[owner[b] as usize]
                ));
                return;
            }
            owner[b] = idx;
        }
    };
    let bs = vol.bs as usize;
    let size = vol.dev.size() as usize;
    mark(0, 1536usize.div_ceil(bs), "reserved start", &mut owner, r);
    let avh_block = (size - 1024) / bs;
    if avh_block < total {
        mark(avh_block, total - avh_block, "reserved end", &mut owner, r);
    }
    for (who, exts) in used {
        for &(s, c) in exts {
            mark(s as usize, c as usize, who, &mut owner, r);
        }
    }
    let mut orphan = Vec::new();
    let mut unmarked = Vec::new();
    for (n, &o) in owner.iter().enumerate() {
        match (bit(n), o != u32::MAX) {
            (true, false) => orphan.push(n),
            (false, true) => unmarked.push(n),
            _ => {}
        }
    }
    if !orphan.is_empty() {
        r.err(format!(
            "{} blocks allocated in the bitmap but used by nothing (first {:?})",
            orphan.len(),
            &orphan[..orphan.len().min(5)]
        ));
    }
    if !unmarked.is_empty() {
        r.err(format!(
            "{} blocks in use but free in the bitmap (first {:?})",
            unmarked.len(),
            &unmarked[..unmarked.len().min(5)]
        ));
    }
}
