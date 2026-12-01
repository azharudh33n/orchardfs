//! Builder for small synthetic HFS+/HFSX images used by the unit tests.
//!
//! It writes just enough structure for the reader: volume header (primary
//! and alternate), catalog / extents / attributes B-trees with real index
//! levels (small 512-byte nodes force several levels), forks with overflow
//! extents, and optionally a journal info block and an empty journal.

use std::cmp::Ordering;

use crate::unicode;

pub const BS: u32 = 4096;
pub const NODE: usize = 512;
pub const DATE: u32 = 3_700_000_000;
pub const UID: u32 = 501;
pub const GID: u32 = 20;
pub const JOURNAL_BLOCKS: u32 = 16;

pub type Rec = (Vec<u8>, Vec<u8>);

pub fn units(s: &str) -> Vec<u16> {
    unicode::to_catalog_name(s)
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// `HFSPlusForkData` bytes.
pub fn fork_bytes(logical: u64, extents: &[(u32, u32)]) -> [u8; 80] {
    assert!(extents.len() <= 8);
    let mut b = [0u8; 80];
    put_u64(&mut b, 0, logical);
    put_u32(&mut b, 12, extents.iter().map(|e| e.1).sum());
    for (i, &(s, c)) in extents.iter().enumerate() {
        put_u32(&mut b, 16 + i * 8, s);
        put_u32(&mut b, 20 + i * 8, c);
    }
    b
}

pub fn extent_record(extents: &[(u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    for (i, &(s, c)) in extents.iter().enumerate() {
        put_u32(&mut b, i * 8, s);
        put_u32(&mut b, i * 8 + 4, c);
    }
    b
}

/// File record fields that tests vary.
#[derive(Clone)]
pub struct FileRec {
    pub mode: u16,
    pub file_type: [u8; 4],
    pub creator: [u8; 4],
    pub finder_flags: u16,
    pub owner_flags: u8,
    pub special: u32,
    pub data: [u8; 80],
    pub rsrc: [u8; 80],
}

impl Default for FileRec {
    fn default() -> Self {
        Self {
            mode: 0o100644,
            file_type: [0; 4],
            creator: [0; 4],
            finder_flags: 0,
            owner_flags: 0,
            special: 0,
            data: [0; 80],
            rsrc: [0; 80],
        }
    }
}

fn common(
    kind: u16,
    id: u32,
    mode: u16,
    finder_flags: u16,
    owner_flags: u8,
    special: u32,
    len: usize,
) -> Vec<u8> {
    let mut b = vec![0u8; len];
    put_u16(&mut b, 0, kind);
    put_u32(&mut b, 8, id);
    for (i, d) in [DATE, DATE + 10, DATE + 20, DATE + 30, 0]
        .iter()
        .enumerate()
    {
        put_u32(&mut b, 12 + 4 * i, *d);
    }
    put_u32(&mut b, 32, UID);
    put_u32(&mut b, 36, GID);
    b[41] = owner_flags;
    put_u16(&mut b, 42, mode);
    put_u32(&mut b, 44, special);
    put_u16(&mut b, 56, finder_flags);
    b
}

pub fn folder_record(id: u32, valence: u32, finder_flags: u16) -> Vec<u8> {
    let mut b = common(1, id, 0o040755, finder_flags, 0, 0, 88);
    put_u32(&mut b, 4, valence);
    b
}

pub fn file_record(id: u32, f: &FileRec) -> Vec<u8> {
    let mut b = common(2, id, f.mode, f.finder_flags, f.owner_flags, f.special, 248);
    b[48..52].copy_from_slice(&f.file_type);
    b[52..56].copy_from_slice(&f.creator);
    b[88..168].copy_from_slice(&f.data);
    b[168..248].copy_from_slice(&f.rsrc);
    b
}

pub fn thread_record(folder: bool, parent: u32, name: &[u16]) -> Vec<u8> {
    let mut b = vec![0u8; 10];
    put_u16(&mut b, 0, if folder { 3 } else { 4 });
    put_u32(&mut b, 4, parent);
    put_u16(&mut b, 8, name.len() as u16);
    b.extend(name.iter().flat_map(|u| u.to_be_bytes()));
    b
}

pub fn catalog_key(parent: u32, name: &[u16]) -> Vec<u8> {
    let mut k = Vec::new();
    k.extend_from_slice(&parent.to_be_bytes());
    k.extend_from_slice(&(name.len() as u16).to_be_bytes());
    k.extend(name.iter().flat_map(|u| u.to_be_bytes()));
    k
}

/// Pack sorted records into a B-tree; returns the node bytes.
pub fn build_btree(
    recs: &[Rec],
    node_size: usize,
    max_key_len: u16,
    attrs: u32,
    kct: u8,
    min_nodes: usize,
) -> Vec<u8> {
    struct N {
        kind: i8,
        height: u8,
        recs: Vec<Vec<u8>>,
        first_key: Vec<u8>,
    }
    let fits = |n: &N, extra: usize| {
        let used: usize = n.recs.iter().map(Vec::len).sum();
        14 + used + extra + 2 * (n.recs.len() + 2) <= node_size
    };
    let pack = |items: Vec<(Vec<u8>, Vec<u8>)>, kind: i8, height: u8| -> Vec<N> {
        let mut out: Vec<N> = Vec::new();
        for (key, rec) in items {
            if out.last().is_none_or(|n| !fits(n, rec.len())) {
                out.push(N {
                    kind,
                    height,
                    recs: Vec::new(),
                    first_key: key.clone(),
                });
            }
            out.last_mut().unwrap().recs.push(rec);
        }
        out
    };
    let leaf_items = recs
        .iter()
        .map(|(k, d)| {
            let mut r = (k.len() as u16).to_be_bytes().to_vec();
            r.extend_from_slice(k);
            r.extend_from_slice(d);
            (k.clone(), r)
        })
        .collect();
    let mut levels = vec![pack(leaf_items, -1, 1)];
    if levels[0].is_empty() {
        levels.clear();
    }
    // Node numbers: header 0, then levels bottom-up.
    let mut first_num = vec![];
    let mut next = 1u32;
    while let Some(level) = levels.last() {
        first_num.push(next);
        next += level.len() as u32;
        if level.len() == 1 {
            break;
        }
        let base = *first_num.last().unwrap();
        let height = level[0].height + 1;
        let items = level
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let mut key = n.first_key.clone();
                let mut r;
                if attrs & 4 != 0 {
                    r = (key.len() as u16).to_be_bytes().to_vec();
                } else {
                    key.resize(max_key_len as usize, 0);
                    r = max_key_len.to_be_bytes().to_vec();
                }
                r.extend_from_slice(&key);
                r.extend_from_slice(&(base + i as u32).to_be_bytes());
                (n.first_key.clone(), r)
            })
            .collect();
        levels.push(pack(items, 0, height));
    }
    let total = (next as usize).max(min_nodes);
    let mut out = vec![0u8; total * node_size];
    let write_node = |out: &mut [u8],
                      num: usize,
                      flink: u32,
                      blink: u32,
                      kind: i8,
                      height: u8,
                      recs: &[Vec<u8>]| {
        let b = &mut out[num * node_size..(num + 1) * node_size];
        put_u32(b, 0, flink);
        put_u32(b, 4, blink);
        b[8] = kind as u8;
        b[9] = height;
        put_u16(b, 10, recs.len() as u16);
        let mut off = 14;
        for (i, r) in recs.iter().enumerate() {
            put_u16(b, node_size - 2 * (i + 1), off as u16);
            b[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        put_u16(b, node_size - 2 * (recs.len() + 1), off as u16);
    };
    for (li, level) in levels.iter().enumerate() {
        let base = first_num[li];
        for (i, n) in level.iter().enumerate() {
            let num = base + i as u32;
            let flink = if i + 1 < level.len() { num + 1 } else { 0 };
            let blink = if i > 0 { num - 1 } else { 0 };
            write_node(
                &mut out,
                num as usize,
                flink,
                blink,
                n.kind,
                n.height,
                &n.recs,
            );
        }
    }
    let mut header = vec![0u8; 106];
    let depth = levels.len() as u16;
    put_u16(&mut header, 0, depth);
    put_u32(&mut header, 2, if depth > 0 { next - 1 } else { 0 });
    put_u32(&mut header, 6, recs.len() as u32);
    let leaves = levels.first().map_or(0, |l| l.len() as u32);
    put_u32(&mut header, 10, if leaves > 0 { 1 } else { 0 });
    put_u32(&mut header, 14, leaves);
    put_u16(&mut header, 18, node_size as u16);
    put_u16(&mut header, 20, max_key_len);
    put_u32(&mut header, 22, total as u32);
    header[37] = kct;
    put_u32(&mut header, 38, attrs);
    let map_len = node_size - 14 - 106 - 128 - 8;
    let mut map = vec![0u8; map_len];
    for i in 0..total.min(map_len * 8) {
        map[i / 8] |= 0x80 >> (i % 8);
    }
    write_node(&mut out, 0, 0, 0, 1, 0, &[header, vec![0u8; 128], map]);
    out
}

/// A finished image plus where things landed.
pub struct Built {
    pub image: Vec<u8>,
    /// Catalog runs `(start block, block count)` in fork order.
    pub catalog_runs: Vec<(u32, u32)>,
    /// Byte offset and size of the journal (header + buffer), if any.
    pub journal: Option<(u64, u64)>,
}

impl Built {
    /// Byte offset in the image of catalog node `n`.
    pub fn catalog_node(&self, n: usize) -> usize {
        let mut off = n * NODE;
        for &(s, c) in &self.catalog_runs {
            let run = c as usize * BS as usize;
            if off < run {
                return s as usize * BS as usize + off;
            }
            off -= run;
        }
        panic!("node {n} outside catalog");
    }
}

pub struct Builder {
    pub data: Vec<u8>,
    next_block: u32,
    pub hfsx: bool,
    pub case_sensitive: bool,
    pub journaled: bool,
    pub last_mounted: [u8; 4],
    cat: Vec<Rec>,
    ext: Vec<Rec>,
    attr: Vec<Rec>,
    valence: std::collections::HashMap<u32, u32>,
}

impl Builder {
    pub fn new(volname: &str, hfsx: bool, case_sensitive: bool) -> Self {
        let mut b = Self {
            data: vec![0u8; BS as usize],
            next_block: 1,
            hfsx,
            case_sensitive,
            journaled: false,
            last_mounted: *b"10.0",
            cat: Vec::new(),
            ext: Vec::new(),
            attr: Vec::new(),
            valence: Default::default(),
        };
        let name = units(volname);
        b.cat.push((catalog_key(1, &name), folder_record(2, 0, 0)));
        b.cat
            .push((catalog_key(2, &[]), thread_record(true, 1, &name)));
        b
    }

    /// Allocate `blocks` contiguous blocks; returns the first one.
    pub fn alloc_blocks(&mut self, blocks: u32) -> u32 {
        let start = self.next_block;
        self.next_block += blocks;
        self.data.resize(self.next_block as usize * BS as usize, 0);
        start
    }

    /// Store `bytes` contiguously; returns `(start, count)`.
    pub fn alloc(&mut self, bytes: &[u8]) -> (u32, u32) {
        let count = (bytes.len() as u32).div_ceil(BS).max(1);
        let start = self.alloc_blocks(count);
        let off = start as usize * BS as usize;
        self.data[off..off + bytes.len()].copy_from_slice(bytes);
        (start, count)
    }

    pub fn folder(&mut self, parent: u32, id: u32, name: &str) {
        self.folder_flags(parent, id, name, 0);
    }

    pub fn folder_flags(&mut self, parent: u32, id: u32, name: &str, finder_flags: u16) {
        let n = units(name);
        *self.valence.entry(parent).or_default() += 1;
        self.cat
            .push((catalog_key(parent, &n), folder_record(id, 0, finder_flags)));
        self.cat
            .push((catalog_key(id, &[]), thread_record(true, parent, &n)));
    }

    pub fn file_rec(&mut self, parent: u32, id: u32, name: &str, rec: &FileRec) {
        let n = units(name);
        *self.valence.entry(parent).or_default() += 1;
        self.cat
            .push((catalog_key(parent, &n), file_record(id, rec)));
        self.cat
            .push((catalog_key(id, &[]), thread_record(false, parent, &n)));
    }

    /// Regular file with contiguous data.
    pub fn file(&mut self, parent: u32, id: u32, name: &str, content: &[u8]) {
        let e = self.alloc(content);
        let rec = FileRec {
            data: fork_bytes(content.len() as u64, &[e]),
            ..Default::default()
        };
        self.file_rec(parent, id, name, &rec);
    }

    pub fn extents_record(
        &mut self,
        file_id: u32,
        fork_type: u8,
        start: u32,
        extents: &[(u32, u32)],
    ) {
        let mut k = vec![fork_type, 0];
        k.extend_from_slice(&file_id.to_be_bytes());
        k.extend_from_slice(&start.to_be_bytes());
        self.ext.push((k, extent_record(extents)));
    }

    fn attr_key(file_id: u32, name: &str, start: u32) -> Vec<u8> {
        let n: Vec<u16> = name.encode_utf16().collect();
        let mut k = vec![0, 0];
        k.extend_from_slice(&file_id.to_be_bytes());
        k.extend_from_slice(&start.to_be_bytes());
        k.extend_from_slice(&(n.len() as u16).to_be_bytes());
        k.extend(n.iter().flat_map(|u| u.to_be_bytes()));
        k
    }

    pub fn xattr_inline(&mut self, file_id: u32, name: &str, value: &[u8]) {
        let mut d = vec![0u8; 16];
        put_u32(&mut d, 0, 0x10);
        put_u32(&mut d, 12, value.len() as u32);
        d.extend_from_slice(value);
        if d.len() % 2 == 1 {
            d.push(0);
        }
        self.attr.push((Self::attr_key(file_id, name, 0), d));
    }

    /// Fork-backed attribute of more than 8 blocks: eight one-block inline
    /// extents (with gaps) and the rest in an extents attribute record.
    pub fn xattr_fork(&mut self, file_id: u32, name: &str, value: &[u8]) {
        let bs = BS as usize;
        assert!(value.len() > 8 * bs);
        let mut inline = Vec::new();
        for i in 0..8 {
            inline.push(self.alloc(&value[i * bs..(i + 1) * bs]));
            self.alloc_blocks(1);
        }
        let rest = self.alloc(&value[8 * bs..]);
        let mut d = vec![0u8; 8];
        put_u32(&mut d, 0, 0x20);
        let mut fork = fork_bytes(value.len() as u64, &inline);
        put_u32(&mut fork, 12, 8 + rest.1);
        d.extend_from_slice(&fork);
        self.attr.push((Self::attr_key(file_id, name, 0), d));
        let mut e = vec![0u8; 8];
        put_u32(&mut e, 0, 0x30);
        e.extend_from_slice(&extent_record(&[rest]));
        self.attr.push((Self::attr_key(file_id, name, 8), e));
    }

    pub fn finish(mut self) -> Built {
        let cs = self.case_sensitive;
        // Journal info block and journal (64 KiB) when journaled.
        let journal = if self.journaled {
            let jib = self.alloc_blocks(1);
            let jstart = self.alloc_blocks(JOURNAL_BLOCKS);
            let joff = u64::from(jstart) * u64::from(BS);
            let jsize = u64::from(JOURNAL_BLOCKS * BS);
            let o = jib as usize * BS as usize;
            put_u32(&mut self.data, o, 1);
            put_u64(&mut self.data, o + 36, joff);
            put_u64(&mut self.data, o + 44, jsize);
            write_journal_header(
                &mut self.data[joff as usize..],
                512,
                512,
                jsize,
                false,
                None,
            );
            let mut jf = FileRec {
                data: fork_bytes(jsize, &[(jstart, JOURNAL_BLOCKS)]),
                finder_flags: 0x4000,
                ..Default::default()
            };
            self.file_rec(2, 90, ".journal", &jf);
            jf.data = fork_bytes(u64::from(BS), &[(jib, 1)]);
            self.file_rec(2, 91, ".journal_info_block", &jf);
            Some((jib, joff, jsize))
        } else {
            None
        };
        // Folder valences.
        for (_, data) in &mut self.cat {
            if data.len() == 88 {
                let id = u32::from_be_bytes(data[8..12].try_into().unwrap());
                put_u32(data, 4, self.valence.get(&id).copied().unwrap_or(0));
            }
        }
        let mut cat = std::mem::take(&mut self.cat);
        cat.sort_by(|a, b| {
            let pa = u32::from_be_bytes(a.0[0..4].try_into().unwrap());
            let pb = u32::from_be_bytes(b.0[0..4].try_into().unwrap());
            let na = crate::bytes::utf16_units(&a.0[6..]);
            let nb = crate::bytes::utf16_units(&b.0[6..]);
            pa.cmp(&pb).then_with(|| unicode::compare(na, nb, cs))
        });
        for w in cat.windows(2) {
            assert_ne!(w[0].0, w[1].0, "duplicate catalog key");
        }
        let kct = if cs { 0xBC } else { 0xCF };
        // At least 10 blocks of nodes, so the catalog fork can use all eight
        // inline extents (one block each, with gaps) plus an overflow extent.
        let per_block = BS as usize / NODE;
        let cat_bytes = build_btree(&cat, NODE, 516, 6, kct, 10 * per_block);
        let cat_blocks = (cat_bytes.len() as u32).div_ceil(BS);
        let mut runs = Vec::new();
        for i in 0..8usize {
            runs.push(self.alloc(&cat_bytes[i * BS as usize..(i + 1) * BS as usize]));
            self.alloc_blocks(1);
        }
        let last = self.alloc(&cat_bytes[8 * BS as usize..]);
        self.extents_record(4, 0, 8, &[last]);

        let mut ext = std::mem::take(&mut self.ext);
        ext.sort_by_key(|(k, _)| {
            (
                u32::from_be_bytes(k[2..6].try_into().unwrap()),
                k[0],
                u32::from_be_bytes(k[6..10].try_into().unwrap()),
            )
        });
        let ext_bytes = build_btree(&ext, NODE, 10, 2, 0, 0);
        let ext_run = self.alloc(&ext_bytes);

        let mut attr = std::mem::take(&mut self.attr);
        attr.sort_by(|a, b| {
            let key = |k: &[u8]| {
                (
                    u32::from_be_bytes(k[2..6].try_into().unwrap()),
                    k[12..].to_vec(),
                    u32::from_be_bytes(k[6..10].try_into().unwrap()),
                )
            };
            key(&a.0).cmp(&key(&b.0))
        });
        let attr_bytes = build_btree(&attr, NODE, 266, 6, 0, 0);
        let attr_run = self.alloc(&attr_bytes);

        // A little free space, then the alternate header block.
        self.alloc_blocks(4);
        let total = self.next_block + 1;
        self.data.resize(total as usize * BS as usize, 0);

        let mut vh = vec![0u8; 512];
        vh[0..2].copy_from_slice(if self.hfsx { b"HX" } else { b"H+" });
        put_u16(&mut vh, 2, if self.hfsx { 5 } else { 4 });
        let mut attrs = 1 << 8;
        if journal.is_some() {
            attrs |= 1 << 13;
        }
        put_u32(&mut vh, 4, attrs);
        vh[8..12].copy_from_slice(&self.last_mounted);
        put_u32(&mut vh, 12, journal.map_or(0, |j| j.0));
        put_u32(&mut vh, 16, DATE);
        put_u32(&mut vh, 20, DATE);
        put_u32(&mut vh, 40, BS);
        put_u32(&mut vh, 44, total);
        put_u32(&mut vh, 48, 4);
        put_u64(&mut vh, 104, 0x0123_4567_89AB_CDEF);
        vh[192..272].copy_from_slice(&fork_bytes(ext_bytes.len() as u64, &[ext_run]));
        let mut catf = fork_bytes(cat_bytes.len() as u64, &runs);
        put_u32(&mut catf, 12, cat_blocks);
        vh[272..352].copy_from_slice(&catf);
        runs.push(last);
        vh[352..432].copy_from_slice(&fork_bytes(attr_bytes.len() as u64, &[attr_run]));
        self.data[1024..1536].copy_from_slice(&vh);
        let alt = self.data.len() - 1024;
        self.data[alt..alt + 512].copy_from_slice(&vh);
        Built {
            image: self.data,
            catalog_runs: runs,
            journal: journal.map(|j| (j.1, j.2)),
        }
    }
}

fn checksum(b: &[u8]) -> u32 {
    let mut ck: u32 = 0;
    for &byte in b {
        ck = (ck << 8) ^ ck.wrapping_add(u32::from(byte));
    }
    !ck
}

fn put_e32(b: &mut [u8], off: usize, v: u32, le: bool) {
    b[off..off + 4].copy_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}
fn put_e64(b: &mut [u8], off: usize, v: u64, le: bool) {
    b[off..off + 8].copy_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
}

/// Write a journal header at the start of `j` (`start == end` unless
/// `range` is given).
pub fn write_journal_header(
    j: &mut [u8],
    start: u64,
    end: u64,
    size: u64,
    le: bool,
    range: Option<(u64, u64)>,
) {
    let (start, end) = range.unwrap_or((start, end));
    let h = &mut j[..512];
    h.fill(0);
    put_e32(h, 0, 0x4A4E_4C78, le);
    put_e32(h, 4, 0x1234_5678, le);
    put_e64(h, 8, start, le);
    put_e64(h, 16, end, le);
    put_e64(h, 24, size, le);
    put_e32(h, 32, 4096, le);
    put_e32(h, 40, 512, le);
    let ck = checksum(&h[..44]);
    put_e32(h, 36, ck, le);
}

/// Write block lists, each holding (byte offset, data) blocks, into the
/// journal at `jstart`, starting at journal offset `start`, and mark the
/// journal dirty.
pub fn write_transactions(
    img: &mut [u8],
    jstart: u64,
    jsize: u64,
    start: u64,
    lists: &[Vec<(u64, Vec<u8>)>],
    le: bool,
) {
    let blhdr_size = 4096usize;
    let mut stream = Vec::new();
    for blocks in lists {
        let mut list = vec![0u8; blhdr_size];
        let n = blocks.len() as u16 + 1;
        let payload: usize = blocks.iter().map(|b| b.1.len()).sum();
        list[0..2].copy_from_slice(&if le { n.to_le_bytes() } else { n.to_be_bytes() });
        list[2..4].copy_from_slice(&if le { n.to_le_bytes() } else { n.to_be_bytes() });
        put_e32(&mut list, 4, (blhdr_size + payload) as u32, le);
        // Newer journals keep a sequence number in binfo[0]; use one here.
        put_e32(&mut list, 28, 7, le);
        for (i, (off, data)) in blocks.iter().enumerate() {
            let o = 16 * (i + 1);
            put_e64(&mut list, o, off / 512, le);
            put_e32(&mut list, o + 8, data.len() as u32, le);
        }
        let ck = checksum(&list[..32]);
        put_e32(&mut list, 8, ck, le);
        stream.extend_from_slice(&list);
        for (_, d) in blocks {
            stream.extend_from_slice(d);
        }
    }
    // Circular write after the 512-byte journal header.
    let mut pos = start;
    for &byte in &stream {
        if pos >= jsize {
            pos = 512 + (pos - jsize);
        }
        img[(jstart + pos) as usize] = byte;
        pos += 1;
    }
    if pos >= jsize {
        pos = 512 + (pos - jsize);
    }
    write_journal_header(
        &mut img[jstart as usize..],
        0,
        0,
        jsize,
        le,
        Some((start, pos)),
    );
}

/// Sectors (byte offset, 512 bytes) where `b` differs from `a`.
pub fn diff_sectors(a: &[u8], b: &[u8]) -> Vec<(u64, Vec<u8>)> {
    assert_eq!(a.len(), b.len());
    a.chunks(512)
        .zip(b.chunks(512))
        .enumerate()
        .filter(|(_, (x, y))| x != y)
        .map(|(i, (_, y))| (i as u64 * 512, y.to_vec()))
        .collect()
}

#[allow(dead_code)]
pub fn order(a: &str, b: &str, cs: bool) -> Ordering {
    unicode::compare(units(a), units(b), cs)
}
