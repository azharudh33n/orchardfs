//! Test-only builders for hand-made APFS structures, and end-to-end tests on
//! a small synthetic container.
//!
//! The builders follow the reader's own understanding of the reference, so
//! they prove internal consistency and robustness, not conformance. Real
//! macOS-made fixtures (see `tests/fixtures.rs`) prove conformance.

use std::io;
use std::sync::Mutex;

use orchardfs_vfs::BlockDevice;

use crate::btree::{BTREE_INFO_SIZE, BTREE_PHYSICAL, NODE_HEADER_SIZE};
use crate::object::{
    seal, OBJECT_TYPE_BTREE, OBJECT_TYPE_BTREE_NODE, OBJECT_TYPE_OMAP, OBJ_PHYSICAL,
};

pub(crate) const BS: usize = 4096;

pub(crate) type Entry = (Vec<u8>, Option<Vec<u8>>);

/// In-memory block device.
pub(crate) struct MemDev {
    data: Mutex<Vec<u8>>,
}

impl MemDev {
    pub fn new(block_size: usize, blocks: usize) -> Self {
        Self {
            data: Mutex::new(vec![0; block_size * blocks]),
        }
    }

    /// Write `bytes` at the start of block `block`.
    pub fn put(&self, block: u64, bytes: Vec<u8>) {
        let mut d = self.data.lock().unwrap();
        let off = block as usize * BS;
        d[off..off + bytes.len()].copy_from_slice(&bytes);
    }

    pub fn patch(&self, offset: usize, bytes: &[u8]) {
        self.data.lock().unwrap()[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
}

impl BlockDevice for MemDev {
    fn size(&self) -> u64 {
        self.data.lock().unwrap().len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let d = self.data.lock().unwrap();
        let src = (offset as usize)
            .checked_add(buf.len())
            .and_then(|end| d.get(offset as usize..end))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct NodeSpec<'a> {
    pub oid: u64,
    pub xid: u64,
    pub root: bool,
    pub leaf: bool,
    pub level: u16,
    /// Physical node header and (on a root) `BTREE_PHYSICAL` tree flag.
    pub physical: bool,
    pub fixed: Option<(u32, u32)>,
    pub entries: &'a [Entry],
    pub subtype: u32,
}

/// Build a sealed B-tree node block.
pub(crate) fn build_node(s: &NodeSpec) -> Vec<u8> {
    let mut b = vec![0u8; BS];
    let flags: u16 =
        u16::from(s.root) | (u16::from(s.leaf) << 1) | (u16::from(s.fixed.is_some()) << 2);
    let level = if s.leaf { 0 } else { s.level };
    let toc_len = s.entries.len() * if s.fixed.is_some() { 4 } else { 8 };
    let key_start = NODE_HEADER_SIZE + toc_len;
    let val_end = if s.root { BS - BTREE_INFO_SIZE } else { BS };
    let (mut kpos, mut vpos) = (0usize, 0usize);
    let (mut longest_k, mut longest_v) = (0usize, 0usize);
    for (i, (k, v)) in s.entries.iter().enumerate() {
        b[key_start + kpos..key_start + kpos + k.len()].copy_from_slice(k);
        let voff = match v {
            Some(v) => {
                vpos += v.len();
                b[val_end - vpos..val_end - vpos + v.len()].copy_from_slice(v);
                longest_v = longest_v.max(v.len());
                vpos as u16
            }
            None => 0xffff,
        };
        longest_k = longest_k.max(k.len());
        if s.fixed.is_some() {
            let e = NODE_HEADER_SIZE + i * 4;
            b[e..e + 2].copy_from_slice(&(kpos as u16).to_le_bytes());
            b[e + 2..e + 4].copy_from_slice(&voff.to_le_bytes());
        } else {
            let e = NODE_HEADER_SIZE + i * 8;
            b[e..e + 2].copy_from_slice(&(kpos as u16).to_le_bytes());
            b[e + 2..e + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
            b[e + 4..e + 6].copy_from_slice(&voff.to_le_bytes());
            b[e + 6..e + 8].copy_from_slice(&(v.as_ref().map_or(0, Vec::len) as u16).to_le_bytes());
        }
        kpos += k.len();
    }
    assert!(key_start + kpos + vpos <= val_end, "test node overflows");
    b[32..34].copy_from_slice(&flags.to_le_bytes());
    b[34..36].copy_from_slice(&level.to_le_bytes());
    b[36..40].copy_from_slice(&(s.entries.len() as u32).to_le_bytes());
    b[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
    b[44..46].copy_from_slice(&(kpos as u16).to_le_bytes());
    b[46..48].copy_from_slice(&((val_end - key_start - kpos - vpos) as u16).to_le_bytes());
    if s.root {
        let f = BS - BTREE_INFO_SIZE;
        let (ks, vs) = s.fixed.unwrap_or((0, 0));
        let bt_flags = if s.physical { BTREE_PHYSICAL } else { 0 };
        for (i, v) in [
            bt_flags,
            BS as u32,
            ks,
            vs,
            longest_k as u32,
            longest_v as u32,
        ]
        .iter()
        .enumerate()
        {
            b[f + 4 * i..f + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[f + 24..f + 32].copy_from_slice(&(s.entries.len() as u64).to_le_bytes());
        b[f + 32..f + 40].copy_from_slice(&1u64.to_le_bytes());
    }
    let t = if s.root {
        OBJECT_TYPE_BTREE
    } else {
        OBJECT_TYPE_BTREE_NODE
    } | if s.physical { OBJ_PHYSICAL } else { 0 };
    header(&mut b, s.oid, s.xid, t, s.subtype);
    seal(&mut b);
    b
}

pub(crate) fn header(b: &mut [u8], oid: u64, xid: u64, t: u32, subtype: u32) {
    b[8..16].copy_from_slice(&oid.to_le_bytes());
    b[16..24].copy_from_slice(&xid.to_le_bytes());
    b[24..28].copy_from_slice(&t.to_le_bytes());
    b[28..32].copy_from_slice(&subtype.to_le_bytes());
}

pub(crate) fn omap_entry(oid: u64, xid: u64, flags: u32, paddr: u64) -> Entry {
    let key = [oid.to_le_bytes(), xid.to_le_bytes()].concat();
    let mut val = flags.to_le_bytes().to_vec();
    val.extend_from_slice(&(BS as u32).to_le_bytes());
    val.extend_from_slice(&paddr.to_le_bytes());
    (key, Some(val))
}

/// Write an object map (`omap_phys_t` at `omap_block`, one-leaf tree at `tree_block`).
pub(crate) fn put_omap(dev: &MemDev, omap_block: u64, tree_block: u64, mut entries: Vec<Entry>) {
    let k = |e: &Entry| {
        let n = |o: usize| u64::from_le_bytes(e.0[o..o + 8].try_into().unwrap());
        (n(0), n(8))
    };
    entries.sort_by_key(k);
    dev.put(
        tree_block,
        build_node(&NodeSpec {
            oid: tree_block,
            xid: 1,
            root: true,
            leaf: true,
            physical: true,
            fixed: Some((16, 16)),
            entries: &entries,
            subtype: OBJECT_TYPE_OMAP,
            ..NodeSpec::default()
        }),
    );
    let mut b = vec![0u8; BS];
    header(&mut b, omap_block, 1, OBJECT_TYPE_OMAP | OBJ_PHYSICAL, 0);
    b[40..44].copy_from_slice(&(OBJ_PHYSICAL | OBJECT_TYPE_BTREE).to_le_bytes());
    b[48..56].copy_from_slice(&tree_block.to_le_bytes());
    seal(&mut b);
    dev.put(omap_block, b);
}

#[cfg(test)]
mod e2e {
    use std::io::Write;
    use std::sync::Arc;

    use orchardfs_vfs::{resolve_path, Error, FileKind, Filesystem};

    use super::*;
    use crate::container::Container;
    use crate::names::name_len_and_hash;
    use crate::object::{
        OBJECT_TYPE_CHECKPOINT_MAP, OBJECT_TYPE_FS, OBJECT_TYPE_NX_SUPERBLOCK, OBJECT_TYPE_SPACEMAN,
    };
    use crate::records::*;

    const OBJ_EPHEMERAL: u32 = 0x8000_0000;
    const NANOS: u64 = 1_700_000_000_000_000_000;
    const UF_HIDDEN: u32 = 0x8000;
    const UF_COMPRESSED: u32 = 0x20;

    fn le64(v: u64) -> [u8; 8] {
        v.to_le_bytes()
    }

    fn xf(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        if fields.is_empty() {
            return Vec::new();
        }
        let mut hdr = Vec::new();
        let mut data = Vec::new();
        for (t, d) in fields {
            hdr.extend_from_slice(&[*t, 0]);
            hdr.extend_from_slice(&(d.len() as u16).to_le_bytes());
            data.extend_from_slice(d);
            data.resize(data.len().div_ceil(8) * 8, 0);
        }
        let mut out = (fields.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(&((hdr.len() + data.len()) as u16).to_le_bytes());
        out.extend(hdr);
        out.extend(data);
        out
    }

    fn dstream(size: u64) -> Vec<u8> {
        [
            le64(size),
            le64(size.div_ceil(4096) * 4096),
            le64(0),
            le64(0),
            le64(0),
        ]
        .concat()
    }

    struct Ino {
        id: u64,
        mode: u16,
        nlink: i32,
        bsd: u32,
        name: &'static str,
        size: Option<u64>,
    }

    fn inode(i: Ino) -> Entry {
        let key = le64(jkey_raw(i.id, APFS_TYPE_INODE)).to_vec();
        let mut v = vec![0u8; Inode::FIXED_SIZE];
        v[0..8].copy_from_slice(&le64(2));
        v[8..16].copy_from_slice(&le64(i.id));
        for (n, off) in [16usize, 24, 32, 40].iter().enumerate() {
            v[*off..off + 8].copy_from_slice(&le64(NANOS + n as u64));
        }
        v[56..60].copy_from_slice(&i.nlink.to_le_bytes());
        v[68..72].copy_from_slice(&i.bsd.to_le_bytes());
        v[72..76].copy_from_slice(&501u32.to_le_bytes());
        v[76..80].copy_from_slice(&20u32.to_le_bytes());
        v[80..82].copy_from_slice(&i.mode.to_le_bytes());
        let mut fields = vec![(4u8, format!("{}\0", i.name).into_bytes())];
        if let Some(s) = i.size {
            fields.push((8, dstream(s)));
        }
        v.extend(xf(&fields));
        (key, Some(v))
    }

    fn drec(parent: u64, name: &str, id: u64, dtype: u16) -> Entry {
        let mut key = le64(jkey_raw(parent, APFS_TYPE_DIR_REC)).to_vec();
        key.extend_from_slice(&name_len_and_hash(name, true).to_le_bytes());
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        let mut val = le64(id).to_vec();
        val.extend_from_slice(&le64(NANOS));
        val.extend_from_slice(&dtype.to_le_bytes());
        (key, Some(val))
    }

    /// A directory record whose stored hash is deliberately wrong.
    fn bad_hash_drec(parent: u64, name: &str, id: u64) -> Entry {
        let (mut key, val) = drec(parent, name, id, 8);
        let len = (name.len() as u32 + 1) | (0x12345 << 10);
        key[8..12].copy_from_slice(&len.to_le_bytes());
        (key, val)
    }

    fn xattr_key(id: u64, name: &str) -> Vec<u8> {
        let mut key = le64(jkey_raw(id, APFS_TYPE_XATTR)).to_vec();
        key.extend_from_slice(&(name.len() as u16 + 1).to_le_bytes());
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        key
    }

    fn xattr(id: u64, name: &str, data: &[u8], extra_flags: u16) -> Entry {
        let mut val = (XATTR_DATA_EMBEDDED | extra_flags).to_le_bytes().to_vec();
        val.extend_from_slice(&(data.len() as u16).to_le_bytes());
        val.extend_from_slice(data);
        (xattr_key(id, name), Some(val))
    }

    fn xattr_stream(id: u64, name: &str, oid: u64, size: u64) -> Entry {
        let mut val = XATTR_DATA_STREAM.to_le_bytes().to_vec();
        val.extend_from_slice(&48u16.to_le_bytes());
        val.extend_from_slice(&le64(oid));
        val.extend(dstream(size));
        (xattr_key(id, name), Some(val))
    }

    fn extent(oid: u64, logical: u64, len: u64, phys: u64) -> Entry {
        let key = [le64(jkey_raw(oid, APFS_TYPE_FILE_EXTENT)), le64(logical)].concat();
        (key, Some([le64(len), le64(phys), le64(0)].concat()))
    }

    fn sibling(id: u64, sib: u64, parent: u64, name: &str) -> Entry {
        let key = [le64(jkey_raw(id, APFS_TYPE_SIBLING_LINK)), le64(sib)].concat();
        let mut val = le64(parent).to_vec();
        val.extend_from_slice(&(name.len() as u16 + 1).to_le_bytes());
        val.extend_from_slice(name.as_bytes());
        val.push(0);
        (key, Some(val))
    }

    fn sort_records(r: &mut [Entry]) {
        r.sort_by_key(|(k, _)| {
            let (oid, t) = jkey(k).unwrap();
            let sub = match t {
                APFS_TYPE_DIR_REC => u64::from(u32::from_le_bytes(k[8..12].try_into().unwrap())),
                APFS_TYPE_FILE_EXTENT | APFS_TYPE_SIBLING_LINK => {
                    u64::from_le_bytes(k[8..16].try_into().unwrap())
                }
                _ => 0,
            };
            (oid, t, sub, k.clone())
        });
    }

    const DIR: u16 = 0o040755;
    const REG: u16 = 0o100644;
    const LNK: u16 = 0o120755;

    pub(crate) const HELLO_SIZE: u64 = 13000;

    fn hello_bytes() -> Vec<u8> {
        let mut v = vec![0u8; HELLO_SIZE as usize];
        for (i, b) in v.iter_mut().enumerate().take(4096) {
            *b = (i % 251) as u8 + 1;
        }
        for (i, b) in v.iter_mut().enumerate().take(12288).skip(8192) {
            *b = (i % 13) as u8 + 100;
        }
        v
    }

    fn block_of(data: &[u8]) -> Vec<u8> {
        let mut b = data.to_vec();
        b.resize(b.len().div_ceil(BS) * BS, 0);
        b
    }

    fn nx_superblock(xid: u64, desc_index: u32, desc_len: u32) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        header(&mut b, 1, xid, OBJECT_TYPE_NX_SUPERBLOCK | 0x8000_0000, 0);
        b[32..36].copy_from_slice(b"NXSB");
        b[36..40].copy_from_slice(&(BS as u32).to_le_bytes());
        b[40..48].copy_from_slice(&le64(128));
        b[64..72].copy_from_slice(&le64(2));
        b[72..88].copy_from_slice(&[0x11; 16]);
        b[104..108].copy_from_slice(&4u32.to_le_bytes());
        b[108..112].copy_from_slice(&4u32.to_le_bytes());
        b[112..120].copy_from_slice(&le64(1));
        b[120..128].copy_from_slice(&le64(10));
        b[136..140].copy_from_slice(&desc_index.to_le_bytes());
        b[140..144].copy_from_slice(&desc_len.to_le_bytes());
        b[152..160].copy_from_slice(&le64(0x400));
        b[160..168].copy_from_slice(&le64(20));
        b[180..184].copy_from_slice(&100u32.to_le_bytes());
        b[184..192].copy_from_slice(&le64(1026));
        seal(&mut b);
        b
    }

    fn volume_superblock(oid: u64, xid: u64, t: u32, encrypted: bool) -> Vec<u8> {
        let mut b = vec![0u8; BS];
        header(&mut b, oid, xid, t, 0);
        b[32..36].copy_from_slice(b"APSB");
        b[56..64].copy_from_slice(&le64(1)); // case-insensitive
        b[88..96].copy_from_slice(&le64(50));
        b[116..120].copy_from_slice(&OBJECT_TYPE_BTREE.to_le_bytes()); // virtual root tree
        b[124..128].copy_from_slice(&(OBJ_PHYSICAL | 0x10).to_le_bytes());
        b[128..136].copy_from_slice(&le64(31));
        b[136..144].copy_from_slice(&le64(1028));
        b[152..160].copy_from_slice(&le64(60));
        b[216..224].copy_from_slice(&le64(1));
        b[240..256].copy_from_slice(&[0x22; 16]);
        b[264..272].copy_from_slice(&le64(u64::from(!encrypted)));
        b[704..711].copy_from_slice(b"TestVol");
        b[964..966].copy_from_slice(&0x40u16.to_le_bytes());
        seal(&mut b);
        b
    }

    fn compressed_zlib() -> (Vec<u8>, Vec<u8>) {
        let plain = b"zlib compressed content, zlib compressed content!".repeat(20);
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&plain).unwrap();
        let mut attr = b"fpmc".to_vec();
        attr.extend_from_slice(&3u32.to_le_bytes());
        attr.extend_from_slice(&le64(plain.len() as u64));
        attr.extend(enc.finish().unwrap());
        (plain, attr)
    }

    /// Type 8 (LZVN, resource fork) with one stored chunk.
    fn compressed_fork() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let plain = b"resource fork payload".to_vec();
        let mut attr = b"fpmc".to_vec();
        attr.extend_from_slice(&8u32.to_le_bytes());
        attr.extend_from_slice(&le64(plain.len() as u64));
        let mut fork = 8u32.to_le_bytes().to_vec();
        fork.extend_from_slice(&(8 + 1 + plain.len() as u32).to_le_bytes());
        fork.push(0x06);
        fork.extend_from_slice(&plain);
        (plain, attr, fork)
    }

    /// Build the synthetic container. Layout (4 KiB blocks):
    /// 0 nx copy; 1..=4 descriptor ring; 10 spaceman; 20/21 container omap;
    /// 30 volume sb; 31/32 volume omap; 40 fs index root; 41 snapshot fs
    /// root; 42/43 fs leaves; 50.. file data; 60 snap meta tree; 61 snapshot sb.
    fn build(encrypted: bool) -> MemDev {
        let dev = MemDev::new(BS, 128);
        // Descriptor ring: [map xid5][sb xid5][sb xid7 bad checksum][sb xid6 broken range]
        dev.put(0, nx_superblock(5, 0, 2));
        let mut map = vec![0u8; BS];
        header(&mut map, 9, 5, OBJECT_TYPE_CHECKPOINT_MAP | OBJ_PHYSICAL, 0);
        map[32..36].copy_from_slice(&1u32.to_le_bytes());
        map[36..40].copy_from_slice(&1u32.to_le_bytes());
        map[40..44].copy_from_slice(&(OBJECT_TYPE_SPACEMAN | OBJ_EPHEMERAL).to_le_bytes());
        map[48..52].copy_from_slice(&(BS as u32).to_le_bytes());
        map[64..72].copy_from_slice(&le64(0x400));
        map[72..80].copy_from_slice(&le64(10));
        seal(&mut map);
        dev.put(1, map);
        dev.put(2, nx_superblock(5, 0, 2));
        let mut bad = nx_superblock(7, 1, 2);
        bad[300] ^= 0xff;
        dev.put(3, bad);
        dev.put(4, nx_superblock(6, 2, 2));
        // Space manager.
        let mut sm = vec![0u8; BS];
        header(&mut sm, 0x400, 5, OBJECT_TYPE_SPACEMAN | OBJ_EPHEMERAL, 0);
        sm[72..80].copy_from_slice(&le64(100));
        seal(&mut sm);
        dev.put(10, sm);
        // Container omap: volume 1026 -> block 30.
        put_omap(
            &dev,
            20,
            21,
            vec![omap_entry(1026, 5, 0, 30), omap_entry(1026, 2, 0, 99)],
        );
        dev.put(30, volume_superblock(1026, 5, OBJECT_TYPE_FS, encrypted));
        // Volume omap: fs root has versions at xid 3 (snapshot), 5 (current), 9 (future).
        put_omap(
            &dev,
            31,
            32,
            vec![
                omap_entry(1028, 3, 0, 41),
                omap_entry(1028, 5, 0, 40),
                omap_entry(1028, 9, 0, 44),
                omap_entry(1029, 5, 0, 42),
                omap_entry(1030, 5, 0, 43),
            ],
        );

        let (_, zattr) = compressed_zlib();
        let (_, fattr, fork) = compressed_fork();
        let mut recs = vec![
            inode(Ino {
                id: 2,
                mode: DIR,
                nlink: 7,
                bsd: 0,
                name: "root",
                size: None,
            }),
            drec(2, "Docs", 16, 4),
            drec(2, "hello.txt", 17, 8),
            drec(2, "link", 18, 10),
            drec(2, "hard1", 19, 8),
            drec(2, "flagged", 20, 8),
            drec(2, "Cafe\u{301}", 21, 8),
            drec(2, "packed.txt", 22, 8),
            drec(2, "forked.txt", 23, 8),
            bad_hash_drec(2, "wronghash.txt", 24),
            inode(Ino {
                id: 24,
                mode: REG,
                nlink: 1,
                bsd: 0,
                name: "wronghash.txt",
                size: None,
            }),
            inode(Ino {
                id: 16,
                mode: DIR,
                nlink: 1,
                bsd: 0,
                name: "Docs",
                size: None,
            }),
            drec(16, "hard2", 19, 8),
            inode(Ino {
                id: 17,
                mode: REG,
                nlink: 1,
                bsd: 0,
                name: "hello.txt",
                size: Some(HELLO_SIZE),
            }),
            extent(17, 0, 4096, 50),
            extent(17, 4096, 4096, 0),
            extent(17, 8192, 4096, 51),
            xattr(17, "user.small", b"hi", 0),
            xattr_stream(17, "user.big", 25, 5000),
            extent(25, 0, 8192, 52),
            inode(Ino {
                id: 18,
                mode: LNK,
                nlink: 1,
                bsd: 0,
                name: "link",
                size: None,
            }),
            xattr(
                18,
                "com.apple.fs.symlink",
                b"hello.txt\0",
                XATTR_FILE_SYSTEM_OWNED,
            ),
            inode(Ino {
                id: 19,
                mode: REG,
                nlink: 2,
                bsd: 0,
                name: "hard1",
                size: Some(3),
            }),
            extent(19, 0, 4096, 55),
            sibling(19, 100, 2, "hard1"),
            sibling(19, 101, 16, "hard2"),
            inode(Ino {
                id: 20,
                mode: REG,
                nlink: 1,
                bsd: UF_HIDDEN,
                name: "flagged",
                size: None,
            }),
            inode(Ino {
                id: 21,
                mode: REG,
                nlink: 1,
                bsd: 0,
                name: "Cafe\u{301}",
                size: None,
            }),
            inode(Ino {
                id: 22,
                mode: REG,
                nlink: 1,
                bsd: UF_COMPRESSED,
                name: "packed.txt",
                size: None,
            }),
            xattr(22, "com.apple.decmpfs", &zattr, 0),
            inode(Ino {
                id: 23,
                mode: REG,
                nlink: 1,
                bsd: UF_COMPRESSED,
                name: "forked.txt",
                size: None,
            }),
            xattr(23, "com.apple.decmpfs", &fattr, 0),
            xattr_stream(23, "com.apple.ResourceFork", 26, fork.len() as u64),
            extent(26, 0, 4096, 56),
        ];
        sort_records(&mut recs);
        let mid = recs.len() / 2;
        let (a, b) = recs.split_at(mid);
        dev.put(
            42,
            build_node(&NodeSpec {
                oid: 1029,
                xid: 5,
                leaf: true,
                entries: a,
                subtype: 0xe,
                ..NodeSpec::default()
            }),
        );
        dev.put(
            43,
            build_node(&NodeSpec {
                oid: 1030,
                xid: 5,
                leaf: true,
                entries: b,
                subtype: 0xe,
                ..NodeSpec::default()
            }),
        );
        let index = vec![
            (a[0].0.clone(), Some(le64(1029).to_vec())),
            (b[0].0.clone(), Some(le64(1030).to_vec())),
        ];
        dev.put(
            40,
            build_node(&NodeSpec {
                oid: 1028,
                xid: 5,
                root: true,
                level: 1,
                entries: &index,
                subtype: 0xe,
                ..NodeSpec::default()
            }),
        );

        // Snapshot-era tree (xid 3): root dir with one file.
        let mut old = vec![
            inode(Ino {
                id: 2,
                mode: DIR,
                nlink: 1,
                bsd: 0,
                name: "root",
                size: None,
            }),
            drec(2, "old.txt", 30, 8),
            inode(Ino {
                id: 30,
                mode: REG,
                nlink: 1,
                bsd: 0,
                name: "old.txt",
                size: Some(5),
            }),
            extent(30, 0, 4096, 54),
        ];
        sort_records(&mut old);
        dev.put(
            41,
            build_node(&NodeSpec {
                oid: 1028,
                xid: 3,
                root: true,
                leaf: true,
                entries: &old,
                subtype: 0xe,
                ..NodeSpec::default()
            }),
        );

        // Data.
        let hello = hello_bytes();
        dev.put(50, hello[..4096].to_vec());
        dev.put(51, block_of(&hello[8192..12288]));
        let big: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 256) as u8).collect();
        dev.put(52, block_of(&big));
        dev.put(54, block_of(b"old!\n"));
        dev.put(55, block_of(b"abc"));
        dev.put(56, block_of(&fork));

        // Snapshot metadata tree (physical): snapshot xid 3 -> sblock 61.
        let mut snap_val = [le64(0), le64(61), le64(NANOS), le64(NANOS), le64(0)].concat();
        snap_val.extend_from_slice(&[0u8; 8]);
        snap_val.extend_from_slice(&6u16.to_le_bytes());
        snap_val.extend_from_slice(b"snap1\0");
        let mut name_key = le64(jkey_raw(OBJ_ID_MASK, 11)).to_vec();
        name_key.extend_from_slice(&6u16.to_le_bytes());
        name_key.extend_from_slice(b"snap1\0");
        let snaps = vec![
            (
                le64(jkey_raw(3, APFS_TYPE_SNAP_METADATA)).to_vec(),
                Some(snap_val),
            ),
            (name_key, Some(le64(3).to_vec())),
        ];
        dev.put(
            60,
            build_node(&NodeSpec {
                oid: 60,
                xid: 3,
                root: true,
                leaf: true,
                physical: true,
                entries: &snaps,
                subtype: 0x10,
                ..NodeSpec::default()
            }),
        );
        dev.put(
            61,
            volume_superblock(61, 3, OBJECT_TYPE_FS | OBJ_PHYSICAL, encrypted),
        );
        dev
    }

    fn open() -> Container {
        Container::open(Arc::new(build(false))).unwrap()
    }

    fn read_all(fs: &dyn Filesystem, id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 3000];
        loop {
            let n = fs.read(id, out.len() as u64, &mut buf).unwrap();
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn container_picks_newest_valid_checkpoint() {
        let c = open();
        assert_eq!(c.xid(), 5);
        assert_eq!(c.block_size(), 4096);
        assert_eq!(c.total_bytes(), 128 * 4096);
        assert_eq!(c.free_bytes(), 100 * 4096);
        let v = c.volumes();
        assert_eq!(v.len(), 1);
        assert_eq!(
            (v[0].index, v[0].name.as_str(), v[0].role, v[0].encrypted),
            (0, "TestVol", 0x40, false)
        );
        assert_eq!(crate::role_name(v[0].role), "data");
        assert!(!v[0].case_sensitive);
        assert_eq!(v[0].used_bytes, 50 * 4096);
        assert!(matches!(c.open_volume(3), Err(Error::NotFound)));
    }

    #[test]
    fn browse_lookup_and_metadata() {
        let c = open();
        let fs = c.open_volume(0).unwrap();
        let info = fs.volume_info();
        assert_eq!(info.label, "TestVol");
        assert!(!info.case_sensitive);
        assert_eq!(info.uuid, Some([0x22; 16]));
        let mut names: Vec<_> = fs
            .read_dir(fs.root())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "Cafe\u{301}",
                "Docs",
                "flagged",
                "forked.txt",
                "hard1",
                "hello.txt",
                "link",
                "packed.txt",
                "wronghash.txt"
            ]
        );

        let hello = resolve_path(&fs, "hello.txt").unwrap();
        assert_eq!((hello.id, hello.kind), (17, FileKind::File));
        // Case- and normalization-insensitive lookups (NFC input for an NFD name).
        assert_eq!(resolve_path(&fs, "HELLO.TXT").unwrap().id, 17);
        assert_eq!(resolve_path(&fs, "caf\u{e9}").unwrap().id, 21);
        assert_eq!(resolve_path(&fs, "docs/HARD2").unwrap().id, 19);
        assert!(fs.lookup(2, "missing").unwrap().is_none());
        assert!(matches!(fs.lookup(17, "x"), Err(Error::NotADirectory)));
        assert!(matches!(fs.read_dir(17), Err(Error::NotADirectory)));
        assert!(matches!(fs.metadata(9999), Err(Error::NotFound)));

        let m = fs.metadata(17).unwrap();
        assert_eq!(
            (m.kind, m.size, m.allocated_size, m.mode, m.uid, m.gid),
            (FileKind::File, HELLO_SIZE, 16384, 0o644, 501, 20)
        );
        assert_eq!(m.modified, crate::records::ns_to_time(NANOS + 1));
        assert!(!m.hidden);
        assert!(fs.metadata(20).unwrap().hidden);
        assert_eq!(fs.metadata(16).unwrap().kind, FileKind::Directory);
    }

    #[test]
    fn lookup_survives_wrong_hash() {
        let c = open();
        let fs = c.open_volume(0).unwrap();
        // Before any hashed hit confirms the hash variant, a miss falls back
        // to a linear scan.
        assert_eq!(resolve_path(&fs, "WRONGHASH.TXT").unwrap().id, 24);
        // After a confirmed hit, ASCII misses are answered from the hash.
        assert_eq!(resolve_path(&fs, "hello.txt").unwrap().id, 17);
        assert!(fs.lookup(2, "nothing-here").unwrap().is_none());
        // Non-ASCII names keep the linear fallback.
        assert_eq!(resolve_path(&fs, "CAF\u{c9}").unwrap().id, 21);
    }

    #[test]
    fn reads_with_holes_and_gaps() {
        let c = open();
        let fs = c.open_volume(0).unwrap();
        assert_eq!(read_all(&fs, 17), hello_bytes());
        let mut buf = [0xeeu8; 16];
        assert_eq!(fs.read(17, HELLO_SIZE - 4, &mut buf).unwrap(), 4);
        assert_eq!(fs.read(17, HELLO_SIZE, &mut buf).unwrap(), 0);
        assert_eq!(fs.read(17, 4090, &mut buf).unwrap(), 16);
        assert_eq!(&buf[..6], &hello_bytes()[4090..4096]);
        assert_eq!(&buf[6..], &[0u8; 10]);
        assert!(matches!(fs.read(2, 0, &mut buf), Err(Error::IsADirectory)));
    }

    #[test]
    fn symlinks_xattrs_hard_links() {
        let c = open();
        let fs = c.open_volume(0).unwrap();
        let link = resolve_path(&fs, "link").unwrap();
        assert_eq!(link.kind, FileKind::Symlink);
        assert_eq!(fs.read_link(link.id).unwrap(), "hello.txt");
        assert_eq!(fs.metadata(link.id).unwrap().size, 9);
        assert!(fs.list_xattrs(link.id).unwrap().is_empty());

        let mut x = fs.list_xattrs(17).unwrap();
        x.sort();
        assert_eq!(x, ["user.big", "user.small"]);
        assert_eq!(fs.get_xattr(17, "user.small").unwrap().unwrap(), b"hi");
        let big: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 256) as u8).collect();
        assert_eq!(fs.get_xattr(17, "user.big").unwrap().unwrap(), big);
        assert!(fs.get_xattr(17, "user.none").unwrap().is_none());

        let a = resolve_path(&fs, "hard1").unwrap();
        let b = resolve_path(&fs, "Docs/hard2").unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(fs.metadata(a.id).unwrap().link_count, 2);
        assert_eq!(read_all(&fs, b.id), b"abc");
        let sib = fs.sibling_links(a.id).unwrap();
        assert_eq!(
            sib.iter()
                .map(|s| (s.parent_id, s.name.as_str()))
                .collect::<Vec<_>>(),
            [(2, "hard1"), (16, "hard2")]
        );
    }

    #[test]
    fn compressed_files() {
        let c = open();
        let fs = c.open_volume(0).unwrap();
        let (zplain, _) = compressed_zlib();
        assert_eq!(fs.metadata(22).unwrap().size, zplain.len() as u64);
        assert_eq!(read_all(&fs, 22), zplain);
        // The inline payload is decoded once and served from the cache.
        let cached = fs.decmpfs_cache.chunks().get((22, 0)).unwrap();
        assert_eq!(read_all(&fs, 22), zplain);
        assert!(Arc::ptr_eq(
            &cached,
            &fs.decmpfs_cache.chunks().get((22, 0)).unwrap()
        ));
        assert!(fs.list_xattrs(22).unwrap().is_empty());
        let (fplain, _, _) = compressed_fork();
        assert_eq!(fs.metadata(23).unwrap().size, fplain.len() as u64);
        assert_eq!(read_all(&fs, 23), fplain);
    }

    #[test]
    fn snapshots() {
        let c = open();
        let snaps = c.snapshots(0).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!((snaps[0].xid, snaps[0].name.as_str()), (3, "snap1"));
        let fs = c.open_volume_at_snapshot(0, 3).unwrap();
        let old = resolve_path(&fs, "OLD.txt").unwrap();
        assert_eq!(read_all(&fs, old.id), b"old!\n");
        assert!(fs.lookup(2, "hello.txt").unwrap().is_none());
        assert!(matches!(
            c.open_volume_at_snapshot(0, 4),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn encrypted_volume_is_reported_and_refused() {
        let c = Container::open(Arc::new(build(true))).unwrap();
        assert!(c.volumes()[0].encrypted);
        assert!(matches!(c.open_volume(0), Err(Error::Unsupported(m)) if m == "encrypted volume"));
    }

    #[test]
    fn random_corruption_never_panics() {
        // Flip bytes all over the metadata blocks and re-seal them so the
        // checksum passes; every operation must return, never panic.
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..300 {
            let dev = build(false);
            let block = [0u64, 1, 2, 10, 20, 21, 30, 31, 32, 40, 41, 42, 43, 60, 61]
                [(next() % 15) as usize];
            let mut raw = vec![0u8; BS];
            dev.read_exact_at(block * BS as u64, &mut raw).unwrap();
            for _ in 0..1 + next() % 8 {
                let at = 32 + (next() as usize % (BS - 32));
                raw[at] = next() as u8;
            }
            seal(&mut raw);
            dev.put(block, raw);
            let Ok(c) = Container::open(Arc::new(dev)) else {
                continue;
            };
            let _ = c.snapshots(0);
            let _ = c.open_volume_at_snapshot(0, 3);
            let Ok(fs) = c.open_volume(0) else { continue };
            for id in [2u64, 16, 17, 18, 19, 22, 23] {
                let _ = fs.metadata(id);
                let _ = fs.read_dir(id);
                let _ = fs.lookup(id, "hello.txt");
                let _ = fs.list_xattrs(id);
                let _ = fs.get_xattr(id, "user.big");
                let _ = fs.read_link(id);
                let mut buf = [0u8; 5000];
                let _ = fs.read(id, 0, &mut buf);
            }
        }
    }

    /// Write the synthetic container (bare, no partition table) and a
    /// manifest in the fixture format, to self-test `tests/fixtures.rs`:
    /// `ORCHARD_APFS_DUMP=<dir> cargo test -p orchardfs-apfs -- --ignored dump`
    #[test]
    #[ignore]
    fn dump_synthetic_fixture() {
        use sha2::{Digest, Sha256};
        let Some(dir) = std::env::var_os("ORCHARD_APFS_DUMP") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let dev = build(false);
        let mut img = vec![0u8; dev.size() as usize];
        dev.read_exact_at(0, &mut img).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&img).unwrap();
        std::fs::write(dir.join("apfs-synthetic.img.gz"), gz.finish().unwrap()).unwrap();
        let hexs = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let sha = |b: &[u8]| hexs(&Sha256::digest(b));
        let big: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 256) as u8).collect();
        let (zplain, _) = compressed_zlib();
        let (fplain, _, _) = compressed_fork();
        let manifest = format!(
            r#"{{"name":"apfs-synthetic","fs":"apfs","case_sensitive":false,"volume_name":"TestVol","entries":[
{{"path":"Docs","type":"dir"}},
{{"path":"hello.txt","type":"file","size":{HELLO_SIZE},"sha256":"{}","inode":17,"nlink":1,"xattrs":{{"user.small":"6869","user.big":"{}"}}}},
{{"path":"link","type":"symlink","target":"hello.txt"}},
{{"path":"hard1","type":"file","size":3,"sha256":"{}","inode":19,"nlink":2}},
{{"path":"Docs/hard2","type":"file","size":3,"sha256":"{}","inode":19,"nlink":2}},
{{"path":"Café","type":"file","size":0,"sha256":"{}","inode":21}},
{{"path":"packed.txt","type":"file","size":{},"sha256":"{}","compressed":true}},
{{"path":"forked.txt","type":"file","size":{},"sha256":"{}","compressed":true}}]}}"#,
            sha(&hello_bytes()),
            hexs(&big),
            sha(b"abc"),
            sha(b"abc"),
            sha(b""),
            zplain.len(),
            sha(&zplain),
            fplain.len(),
            sha(&fplain),
        );
        std::fs::write(dir.join("apfs-synthetic.manifest.json"), manifest).unwrap();
    }

    #[test]
    fn rejects_bad_block_zero() {
        let dev = build(false);
        dev.patch(100, &[0xff]);
        assert!(matches!(
            Container::open(Arc::new(dev)),
            Err(Error::Corrupt(_))
        ));
        let dev = MemDev::new(BS, 4);
        assert!(Container::open(Arc::new(dev)).is_err());
    }

    #[test]
    fn non_contiguous_descriptor_area_is_unsupported() {
        let dev = build(false);
        let mut b0 = nx_superblock(5, 0, 2);
        b0[107] |= 0x80;
        seal(&mut b0);
        dev.put(0, b0);
        assert!(matches!(
            Container::open(Arc::new(dev)),
            Err(Error::Unsupported(_))
        ));
    }
}
