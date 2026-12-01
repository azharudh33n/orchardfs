//! End-to-end tests on synthetic images from [`crate::testimg`].

use std::io::{self, Write};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use orchardfs_vfs::{resolve_path, BlockDevice, Error, FileKind, Filesystem, FsType};

use crate::testimg::*;
use crate::HfsPlus;

pub struct Mem(pub Vec<u8>);

impl BlockDevice for Mem {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let src = usize::try_from(offset)
            .ok()
            .and_then(|o| self.0.get(o..o.checked_add(buf.len())?))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

fn open(img: &[u8]) -> orchardfs_vfs::Result<HfsPlus> {
    HfsPlus::open(Arc::new(Mem(img.to_vec())))
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|i| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            if i % 5 == 0 {
                (x >> 16) as u8
            } else {
                b"abcdefghij"[i % 10]
            }
        })
        .collect()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Type 4 resource fork for `data`.
fn zlib_resource_fork(data: &[u8]) -> Vec<u8> {
    let chunks: Vec<Vec<u8>> = data.chunks(0x10000).map(zlib).collect();
    let mut body = (chunks.len() as u32).to_le_bytes().to_vec();
    let mut off = 4 + 8 * chunks.len();
    for c in &chunks {
        body.extend_from_slice(&(off as u32).to_le_bytes());
        body.extend_from_slice(&(c.len() as u32).to_le_bytes());
        off += c.len();
    }
    for c in &chunks {
        body.extend_from_slice(c);
    }
    let mut fork = vec![0u8; 0x100];
    fork[0..4].copy_from_slice(&0x100u32.to_be_bytes());
    fork.extend_from_slice(&(body.len() as u32).to_be_bytes());
    fork.extend_from_slice(&body);
    fork.extend_from_slice(&[0u8; 50]);
    fork
}

fn decmpfs_header(kind: u32, size: u64) -> Vec<u8> {
    let mut h = b"fpmc".to_vec();
    h.extend_from_slice(&kind.to_le_bytes());
    h.extend_from_slice(&size.to_le_bytes());
    h
}

pub const HELLO: &[u8] = b"Hello, world!\n";

pub fn inner_data() -> Vec<u8> {
    pattern(10 * BS as usize - 96, 1)
}
pub fn big_z_data() -> Vec<u8> {
    pattern(150_000, 2)
}
pub fn lzvn_data() -> Vec<u8> {
    pattern(200_000, 3)
}
pub fn xattr_big() -> Vec<u8> {
    pattern(10 * BS as usize - 500, 4)
}

/// The standard test volume. `rename_hello` changes one name only (same
/// length, same sort position) for journal tests.
pub fn standard(hfsx: bool, cs: bool, journaled: bool, rename_hello: bool) -> Built {
    let mut b = Builder::new("TestVol", hfsx, cs);
    b.journaled = journaled;
    if journaled {
        b.last_mounted = *b"HFSJ";
    }
    // hello.txt: data, resource fork, Finder type, inline and fork xattrs.
    let d = b.alloc(HELLO);
    let rsrc: Vec<u8> = (0..100u8).collect();
    let r = b.alloc(&rsrc);
    b.file_rec(
        2,
        16,
        if rename_hello {
            "hellp.txt"
        } else {
            "hello.txt"
        },
        &FileRec {
            file_type: *b"TEXT",
            creator: *b"ttxt",
            data: fork_bytes(HELLO.len() as u64, &[d]),
            rsrc: fork_bytes(100, &[r]),
            ..Default::default()
        },
    );
    b.xattr_inline(16, "user.test", b"abc");
    b.xattr_fork(16, "user.big", &xattr_big());

    // Café (stored NFD) / inner.bin with ten extents (two in overflow).
    b.folder(2, 17, "Caf\u{e9}");
    let inner = inner_data();
    let mut ext = Vec::new();
    for chunk in inner.chunks(BS as usize) {
        ext.push(b.alloc(chunk));
        b.alloc_blocks(1);
    }
    b.file_rec(
        17,
        18,
        "inner.bin",
        &FileRec {
            data: fork_bytes(inner.len() as u64, &ext[..8]),
            ..Default::default()
        },
    );
    b.extents_record(18, 0, 8, &ext[8..]);

    // Symlink.
    let t = b.alloc(b"hello.txt");
    b.file_rec(
        2,
        19,
        "link",
        &FileRec {
            mode: 0o120755,
            file_type: *b"slnk",
            creator: *b"rhap",
            data: fork_bytes(9, &[t]),
            ..Default::default()
        },
    );

    // File hard links.
    b.folder_flags(2, 20, "\0\0\0\0HFS+ Private Data", 0x4000);
    let s = b.alloc(b"shared content\n");
    b.file_rec(
        20,
        21,
        "iNode123",
        &FileRec {
            special: 2,
            data: fork_bytes(15, &[s]),
            ..Default::default()
        },
    );
    for (id, name) in [(22, "hl1"), (23, "hl2")] {
        b.file_rec(
            2,
            id,
            name,
            &FileRec {
                file_type: *b"hlnk",
                creator: *b"hfs+",
                special: 123,
                ..Default::default()
            },
        );
    }

    // Directory hard link.
    b.folder_flags(2, 24, ".HFS+ Private Directory Data\r", 0x4000);
    b.folder(24, 25, "dir_456");
    b.file(25, 26, "deep.txt", b"deep\n");
    b.file_rec(
        2,
        27,
        "dlink",
        &FileRec {
            file_type: *b"fdrp",
            creator: *b"MACS",
            special: 456,
            ..Default::default()
        },
    );

    // Compressed files.
    let mut x = decmpfs_header(3, 26);
    x.extend_from_slice(&zlib(b"compressed inline content\n"));
    b.file_rec(
        2,
        28,
        "z.txt",
        &FileRec {
            owner_flags: 0x20,
            ..Default::default()
        },
    );
    b.xattr_inline(28, "com.apple.decmpfs", &x);

    let big = big_z_data();
    let fork = zlib_resource_fork(&big);
    let r = b.alloc(&fork);
    b.file_rec(
        2,
        29,
        "big.z",
        &FileRec {
            owner_flags: 0x20,
            rsrc: fork_bytes(fork.len() as u64, &[r]),
            ..Default::default()
        },
    );
    b.xattr_inline(
        29,
        "com.apple.decmpfs",
        &decmpfs_header(4, big.len() as u64),
    );
    b.xattr_inline(29, "user.keep", b"1");

    let enc = lzvn::encode_decmpfs(&lzvn_data()).unwrap();
    let fork = enc.resource_fork.unwrap();
    let r = b.alloc(&fork);
    b.file_rec(
        2,
        30,
        "v.lzvn",
        &FileRec {
            owner_flags: 0x20,
            rsrc: fork_bytes(fork.len() as u64, &[r]),
            ..Default::default()
        },
    );
    b.xattr_inline(30, "com.apple.decmpfs", &enc.xattr);

    // Hidden files, a FIFO, a big directory.
    b.file(2, 31, ".hidden", b"h");
    let d = b.alloc(b"i");
    b.file_rec(
        2,
        32,
        "invis",
        &FileRec {
            finder_flags: 0x4000,
            data: fork_bytes(1, &[d]),
            ..Default::default()
        },
    );
    b.file_rec(
        2,
        34,
        "fifo",
        &FileRec {
            mode: 0o010644,
            ..Default::default()
        },
    );
    b.folder(2, 33, "many");
    for i in 0..60u32 {
        b.file(
            33,
            100 + i,
            &format!("f{i:02}"),
            format!("file {i}\n").as_bytes(),
        );
    }
    if hfsx && cs {
        b.file(2, 40, "README", b"upper");
        b.file(2, 41, "readme", b"lower");
    }
    b.finish()
}

fn read_all(fs: &dyn Filesystem, id: u64) -> Vec<u8> {
    let size = fs.metadata(id).unwrap().size;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 7000];
    loop {
        let n = fs.read(id, out.len() as u64, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out.len() as u64, size);
    out
}

fn path(fs: &dyn Filesystem, p: &str) -> u64 {
    resolve_path(fs, p)
        .unwrap_or_else(|e| panic!("{p}: {e}"))
        .id
}

#[test]
fn opens_and_reports_volume_info() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    assert!(fs.warnings().is_empty(), "{:?}", fs.warnings());
    let info = fs.volume_info();
    assert_eq!(info.label, "TestVol");
    assert_eq!(info.fs_type, FsType::HfsPlus);
    assert!(!info.case_sensitive);
    assert_eq!(info.block_size, BS);
    assert_eq!(info.total_bytes, img.image.len() as u64);
    assert_eq!(info.free_bytes, 4 * u64::from(BS));
    assert_eq!(fs.volume_id(), 0x0123_4567_89AB_CDEF);
    // The catalog really has index levels and uses an overflow extent.
    assert!(fs.catalog.depth >= 2, "depth {}", fs.catalog.depth);
    assert_eq!(img.catalog_runs.len(), 9);
}

#[test]
fn root_listing_hides_private_folders() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let mut names: Vec<String> = fs
        .read_dir(fs.root())
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            ".hidden",
            "Cafe\u{301}",
            "big.z",
            "dlink",
            "fifo",
            "hello.txt",
            "hl1",
            "hl2",
            "invis",
            "link",
            "many",
            "v.lzvn",
            "z.txt"
        ]
    );
    assert!(fs
        .lookup(fs.root(), "\0\0\0\0HFS+ Private Data")
        .unwrap()
        .is_none());
    assert!(fs
        .lookup(fs.root(), ".HFS+ Private Directory Data\r")
        .unwrap()
        .is_none());
}

#[test]
fn lookup_is_case_and_normalization_insensitive() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    for name in ["Caf\u{e9}", "Cafe\u{301}", "CAF\u{c9}", "cafe\u{301}"] {
        let e = fs
            .lookup(fs.root(), name)
            .unwrap()
            .unwrap_or_else(|| panic!("{name:?}"));
        assert_eq!(e.id, 17);
        assert_eq!(e.name, "Cafe\u{301}");
        assert_eq!(e.kind, FileKind::Directory);
    }
    assert_eq!(fs.lookup(fs.root(), "HELLO.TXT").unwrap().unwrap().id, 16);
    assert!(fs.lookup(fs.root(), "nope").unwrap().is_none());
    assert!(fs.lookup(fs.root(), "").unwrap().is_none());
    assert!(fs.lookup(fs.root(), &"x".repeat(300)).unwrap().is_none());
}

#[test]
fn reads_files_with_overflow_extents() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    assert_eq!(read_all(&fs, path(&fs, "hello.txt")), HELLO);
    let inner = path(&fs, "café/INNER.BIN");
    assert_eq!(read_all(&fs, inner), inner_data());
    // Reads that straddle extents, and reads at and past EOF.
    let data = inner_data();
    let mut buf = vec![0u8; 5000];
    for off in [
        0u64,
        4095,
        8 * 4096 - 10,
        9 * 4096 + 3,
        data.len() as u64 - 100,
    ] {
        let n = fs.read(inner, off, &mut buf).unwrap();
        let want = &data[off as usize..(off as usize + 5000).min(data.len())];
        assert_eq!(&buf[..n], want, "offset {off}");
    }
    assert_eq!(fs.read(inner, data.len() as u64, &mut buf).unwrap(), 0);
    assert_eq!(fs.read(inner, u64::MAX, &mut buf).unwrap(), 0);
}

#[test]
fn big_directory_spans_many_leaves() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let many = path(&fs, "many");
    let entries = fs.read_dir(many).unwrap();
    assert_eq!(entries.len(), 60);
    for i in 0..60u64 {
        let e = fs.lookup(many, &format!("F{i:02}")).unwrap().unwrap();
        assert_eq!(e.id, 100 + i);
        assert_eq!(read_all(&fs, e.id), format!("file {i}\n").as_bytes());
    }
}

#[test]
fn symlinks() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let e = fs.lookup(fs.root(), "link").unwrap().unwrap();
    assert_eq!(e.kind, FileKind::Symlink);
    assert_eq!(fs.read_link(e.id).unwrap(), "hello.txt");
    assert_eq!(fs.metadata(e.id).unwrap().kind, FileKind::Symlink);
    assert!(fs.read_link(path(&fs, "hello.txt")).is_err());
    assert!(
        fs.list_xattrs(e.id).unwrap().is_empty(),
        "symlink Finder type is hidden"
    );
}

#[test]
fn file_hard_links_share_the_indirect_node() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let a = fs.lookup(fs.root(), "hl1").unwrap().unwrap();
    let b = fs.lookup(fs.root(), "hl2").unwrap().unwrap();
    assert_eq!(a.id, 21);
    assert_eq!(b.id, 21);
    assert_eq!(a.kind, FileKind::File);
    let m = fs.metadata(a.id).unwrap();
    assert_eq!(m.link_count, 2);
    assert_eq!(m.size, 15);
    assert_eq!(read_all(&fs, a.id), b"shared content\n");
    // The link's own CNID resolves to the same node.
    assert_eq!(fs.metadata(22).unwrap().id, 21);
}

#[test]
fn directory_hard_links_resolve() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let d = fs.lookup(fs.root(), "dlink").unwrap().unwrap();
    assert_eq!(d.kind, FileKind::Directory);
    assert_eq!(d.id, 25);
    let names: Vec<String> = fs
        .read_dir(d.id)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["deep.txt"]);
    assert_eq!(read_all(&fs, path(&fs, "dlink/deep.txt")), b"deep\n");
}

#[test]
fn extended_attributes_resource_fork_and_finder_info() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let id = path(&fs, "hello.txt");
    let mut names = fs.list_xattrs(id).unwrap();
    names.sort();
    assert_eq!(
        names,
        [
            "com.apple.FinderInfo",
            "com.apple.ResourceFork",
            "user.big",
            "user.test"
        ]
    );
    assert_eq!(fs.get_xattr(id, "user.test").unwrap().unwrap(), b"abc");
    assert_eq!(fs.get_xattr(id, "user.big").unwrap().unwrap(), xattr_big());
    assert_eq!(
        fs.get_xattr(id, "com.apple.ResourceFork").unwrap().unwrap(),
        (0..100u8).collect::<Vec<_>>()
    );
    let fi = fs.get_xattr(id, "com.apple.FinderInfo").unwrap().unwrap();
    assert_eq!(fi.len(), 32);
    assert_eq!(&fi[..8], b"TEXTttxt");
    assert!(fs.get_xattr(id, "user.none").unwrap().is_none());
    assert!(fs.list_xattrs(path(&fs, "many")).unwrap().is_empty());
}

#[test]
fn inline_compressed_payload_is_decoded_once() {
    // A 1 MiB inline zlib payload (one chunk, larger than the old 256 KiB
    // cache limit): each small read used to decode the whole file again.
    let data = pattern(1 << 20, 9);
    let mut x = decmpfs_header(3, data.len() as u64);
    x.extend_from_slice(&zlib(&data));
    let mut b = Builder::new("Bomb", false, false);
    b.file_rec(
        2,
        16,
        "bomb",
        &FileRec {
            owner_flags: 0x20,
            ..Default::default()
        },
    );
    b.xattr_fork(16, "com.apple.decmpfs", &x);
    let img = b.finish();
    let fs = open(&img.image).unwrap();
    let id = path(&fs, "bomb");
    assert_eq!(fs.metadata(id).unwrap().size, data.len() as u64);
    assert!(fs.chunks.is_empty());
    let mut buf = [0u8; 4096];
    assert_eq!(fs.read(id, 0, &mut buf).unwrap(), 4096);
    assert_eq!(fs.chunks.len(), 1, "inline payload cached");
    let cached = fs.chunks.get((id, 0)).unwrap();
    assert_eq!(buf[..], data[..4096]);
    // Later reads anywhere in the file are served from the same decode.
    assert_eq!(fs.read(id, 700_000, &mut buf).unwrap(), 4096);
    assert_eq!(buf[..], data[700_000..704_096]);
    assert!(Arc::ptr_eq(&cached, &fs.chunks.get((id, 0)).unwrap()));
    assert_eq!(fs.chunks.len(), 1);
    assert!(fs.chunks.bytes() <= orchardfs_decmpfs::ChunkCache::DEFAULT_BYTES);
}

#[test]
fn compressed_files_decode() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let z = path(&fs, "z.txt");
    assert_eq!(fs.metadata(z).unwrap().size, 26);
    assert_eq!(read_all(&fs, z), b"compressed inline content\n");
    assert!(
        fs.list_xattrs(z).unwrap().is_empty(),
        "decmpfs xattr is hidden"
    );
    assert!(fs.get_xattr(z, "com.apple.decmpfs").unwrap().is_some());

    let big = path(&fs, "big.z");
    assert_eq!(fs.metadata(big).unwrap().size, 150_000);
    assert_eq!(read_all(&fs, big), big_z_data());
    let mut buf = vec![0u8; 100];
    assert_eq!(fs.read(big, 65_500, &mut buf).unwrap(), 100);
    assert_eq!(buf, big_z_data()[65_500..65_600]);
    assert_eq!(fs.list_xattrs(big).unwrap(), ["user.keep"]);

    let v = path(&fs, "v.lzvn");
    assert_eq!(read_all(&fs, v), lzvn_data());
}

#[test]
fn metadata_times_modes_and_hidden_flags() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let m = fs.metadata(path(&fs, "hello.txt")).unwrap();
    assert_eq!(m.kind, FileKind::File);
    assert_eq!(m.size, HELLO.len() as u64);
    assert_eq!(m.allocated_size, 2 * u64::from(BS));
    assert_eq!(m.mode, 0o644);
    assert_eq!((m.uid, m.gid), (UID, GID));
    let unix = u64::from(DATE) - 2_082_844_800;
    assert_eq!(m.created, Some(UNIX_EPOCH + Duration::from_secs(unix)));
    assert_eq!(
        m.modified,
        Some(UNIX_EPOCH + Duration::from_secs(unix + 10))
    );
    assert_eq!(m.changed, Some(UNIX_EPOCH + Duration::from_secs(unix + 20)));
    assert_eq!(
        m.accessed,
        Some(UNIX_EPOCH + Duration::from_secs(unix + 30))
    );
    assert!(!m.hidden);
    assert!(fs.metadata(path(&fs, ".hidden")).unwrap().hidden);
    assert!(fs.metadata(path(&fs, "invis")).unwrap().hidden);
    let root = fs.metadata(fs.root()).unwrap();
    assert_eq!(root.kind, FileKind::Directory);
    assert_eq!(root.mode, 0o755);
    assert!(!root.hidden);
    let fifo = fs.lookup(fs.root(), "fifo").unwrap().unwrap();
    assert_eq!(fifo.kind, FileKind::Other);
    assert!(matches!(
        fs.read(fifo.id, 0, &mut [0u8; 4]),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn error_kinds() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let file = path(&fs, "hello.txt");
    assert!(matches!(
        fs.read(fs.root(), 0, &mut [0u8; 4]),
        Err(Error::IsADirectory)
    ));
    assert!(matches!(fs.lookup(file, "x"), Err(Error::NotADirectory)));
    assert!(matches!(fs.read_dir(file), Err(Error::NotADirectory)));
    assert!(matches!(fs.metadata(9999), Err(Error::NotFound)));
    assert!(matches!(fs.metadata(u64::MAX), Err(Error::NotFound)));
}

#[test]
fn hfsx_case_sensitive_uses_binary_compare() {
    let img = standard(true, true, false, false);
    let fs = open(&img.image).unwrap();
    let info = fs.volume_info();
    assert_eq!(info.fs_type, FsType::Hfsx);
    assert!(info.case_sensitive);
    assert_eq!(read_all(&fs, path(&fs, "README")), b"upper");
    assert_eq!(read_all(&fs, path(&fs, "readme")), b"lower");
    assert!(fs.lookup(fs.root(), "Readme").unwrap().is_none());
    assert!(fs.lookup(fs.root(), "HELLO.TXT").unwrap().is_none());
    // Normalization still applies.
    assert_eq!(fs.lookup(fs.root(), "Caf\u{e9}").unwrap().unwrap().id, 17);
    // Hard links still work (private folder sorts first on HFSX).
    assert_eq!(fs.lookup(fs.root(), "hl1").unwrap().unwrap().id, 21);
    assert_eq!(fs.read_dir(path(&fs, "many")).unwrap().len(), 60);
}

#[test]
fn hfsx_case_insensitive() {
    let img = standard(true, false, false, false);
    let fs = open(&img.image).unwrap();
    assert!(!fs.volume_info().case_sensitive);
    assert_eq!(fs.lookup(fs.root(), "HELLO.TXT").unwrap().unwrap().id, 16);
}

#[test]
fn alternate_volume_header_fallback() {
    let mut img = standard(false, false, false, false).image;
    img[1024..1536].fill(0);
    let fs = open(&img).unwrap();
    assert_eq!(fs.warnings().len(), 1);
    assert_eq!(read_all(&fs, path(&fs, "hello.txt")), HELLO);
    let n = img.len();
    img[n - 1024..n - 512].fill(0);
    assert!(matches!(open(&img), Err(Error::Corrupt(_))));
}

fn dirty_journal(le: bool, start_from_end: Option<u64>) -> Vec<u8> {
    let a = standard(false, false, true, false);
    let b = standard(false, false, true, true);
    let blocks = diff_sectors(&a.image, &b.image);
    assert!(
        !blocks.is_empty() && blocks.len() < 10,
        "{} sectors differ",
        blocks.len()
    );
    let (jstart, jsize) = a.journal.unwrap();
    let start = start_from_end.map_or(512, |back| jsize - back);
    // First list scribbles over the same sectors; the second, later one
    // must win.
    let junk: Vec<(u64, Vec<u8>)> = blocks.iter().map(|(o, _)| (*o, vec![0xEE; 512])).collect();
    let mut img = a.image;
    write_transactions(&mut img, jstart, jsize, start, &[junk, blocks], le);
    img
}

#[test]
fn clean_journal_is_not_replayed_and_journal_files_are_hidden() {
    let img = standard(false, false, true, false);
    let fs = open(&img.image).unwrap();
    assert!(fs.warnings().is_empty(), "{:?}", fs.warnings());
    assert!(fs.lookup(fs.root(), ".journal").unwrap().is_none());
    assert!(fs
        .lookup(fs.root(), ".journal_info_block")
        .unwrap()
        .is_none());
    assert!(fs.lookup(fs.root(), "hello.txt").unwrap().is_some());
}

#[test]
fn dirty_journal_replays_in_memory() {
    for (le, wrap) in [
        (false, None),
        (true, None),
        (false, Some(1024)),
        (true, Some(2048)),
    ] {
        let img = dirty_journal(le, wrap);
        let before = img.clone();
        let dev = Arc::new(Mem(img));
        let fs = HfsPlus::open(dev.clone()).unwrap();
        assert!(
            fs.journal_replayed(),
            "le={le} wrap={wrap:?}: {:?}",
            fs.warnings()
        );
        assert!(fs.lookup(fs.root(), "hello.txt").unwrap().is_none());
        let e = fs.lookup(fs.root(), "hellp.txt").unwrap().unwrap();
        assert_eq!(read_all(&fs, e.id), HELLO);
        assert_eq!(dev.0, before, "device untouched");
    }
}

#[test]
fn untrusted_journal_is_skipped_with_warning() {
    // Bad header checksum.
    let mut img = dirty_journal(false, None);
    let (jstart, _) = standard(false, false, true, false).journal.unwrap();
    img[jstart as usize + 36] ^= 0xFF;
    let fs = open(&img).unwrap();
    assert!(!fs.journal_replayed());
    assert!(
        fs.warnings().iter().any(|w| w.contains("checksum")),
        "{:?}",
        fs.warnings()
    );
    assert!(fs.lookup(fs.root(), "hello.txt").unwrap().is_some());

    // Last mounted by an implementation that does not journal.
    let mut img = dirty_journal(false, None);
    img[1024 + 8..1024 + 12].copy_from_slice(b"8.10");
    let fs = open(&img).unwrap();
    assert!(!fs.journal_replayed());
    assert!(!fs.warnings().is_empty());

    // Bad block list checksum: replay stops, volume still opens.
    let mut img = dirty_journal(false, None);
    img[jstart as usize + 512 + 8] ^= 0xFF;
    let fs = open(&img).unwrap();
    assert!(!fs.journal_replayed());
    assert!(fs.lookup(fs.root(), "hello.txt").unwrap().is_some());
}

#[test]
fn walk_visits_everything_once() {
    let img = standard(false, false, false, false);
    let fs = open(&img.image).unwrap();
    let mut paths = Vec::new();
    crate::walk(&fs, &mut |p, _, _| {
        paths.push(p.to_string());
        Ok(())
    })
    .unwrap();
    assert!(paths.contains(&"Cafe\u{301}/inner.bin".to_string()));
    assert!(paths.contains(&"dlink/deep.txt".to_string()));
    assert!(paths.contains(&"many/f59".to_string()));
    assert_eq!(paths.len(), 13 + 1 + 1 + 60);
}

#[test]
fn concurrent_reads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HfsPlus>();
    let img = standard(false, false, false, false);
    let fs = Arc::new(open(&img.image).unwrap());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let fs = fs.clone();
            std::thread::spawn(move || {
                let name = if i % 2 == 0 {
                    "big.z"
                } else {
                    "café/inner.bin"
                };
                let id = path(&*fs, name);
                read_all(&*fs, id)
            })
        })
        .collect();
    for (i, h) in handles.into_iter().enumerate() {
        let want = if i % 2 == 0 {
            big_z_data()
        } else {
            inner_data()
        };
        assert_eq!(h.join().unwrap(), want);
    }
}

#[test]
fn btree_cycles_are_detected() {
    let img = standard(false, false, false, false);
    let base = open(&img.image).unwrap();
    let total = base.catalog.total_nodes as usize;
    let root = base.catalog.root as usize;
    drop(base);

    // Every leaf links to itself.
    let mut bad = img.image.clone();
    for n in 1..total {
        let off = img.catalog_node(n);
        if bad[off + 8] == 0xFF {
            bad[off..off + 4].copy_from_slice(&(n as u32).to_be_bytes());
        }
    }
    let fs = open(&bad).unwrap();
    let many = path(&fs, "many");
    let r = fs.read_dir(many);
    assert!(
        matches!(r, Err(Error::Corrupt(_))),
        "{:?}",
        r.map(|v| v.len())
    );
    assert!(crate::walk(&fs, &mut |_, _, _| Ok(())).is_err());

    // Root index node points at itself.
    let mut bad = img.image.clone();
    let off = img.catalog_node(root);
    let rec0 = u16::from_be_bytes([bad[off + NODE - 2], bad[off + NODE - 1]]) as usize;
    let klen = u16::from_be_bytes([bad[off + rec0], bad[off + rec0 + 1]]) as usize;
    let p = off + rec0 + 2 + klen;
    bad[p..p + 4].copy_from_slice(&(root as u32).to_be_bytes());
    assert!(matches!(open(&bad), Err(Error::Corrupt(_))));
}

/// Flip random bytes in the metadata and read everything: errors are fine,
/// panics and hangs are not.
#[test]
fn corrupted_images_never_panic() {
    let img = standard(false, false, true, false).image;
    let dirty = dirty_journal(true, Some(1024));
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..400 {
        let mut bad = if round % 4 == 0 {
            dirty.clone()
        } else {
            img.clone()
        };
        let flips = 1 + rnd() % 24;
        for _ in 0..flips {
            let pos = if rnd() % 3 == 0 {
                1024 + (rnd() % 512) as usize
            } else {
                (rnd() % bad.len() as u64) as usize
            };
            bad[pos] = rnd() as u8;
        }
        exercise(&bad);
    }
    for cut in [0usize, 1000, 1500, 5000, img.len() / 2, img.len() - 1] {
        exercise(&img[..cut]);
    }
}

fn exercise(img: &[u8]) {
    let Ok(fs) = open(img) else { return };
    let _ = fs.volume_info();
    let _ = crate::walk(&fs, &mut |_, e, m| {
        let mut buf = vec![0u8; 70_000];
        let _ = fs.read(e.id, 0, &mut buf);
        let _ = fs.read(e.id, m.size.saturating_sub(10), &mut buf);
        let _ = fs.read_link(e.id);
        if let Ok(names) = fs.list_xattrs(e.id) {
            for n in names {
                let _ = fs.get_xattr(e.id, &n);
            }
        }
        Ok(())
    });
    for id in 0..200 {
        let _ = fs.metadata(id);
        let _ = fs.read_dir(id);
        let _ = fs.lookup(id, "f10");
    }
}

/// Writes the standard image as a fixture (`<dir>/hfsplus-synthetic.img.gz`
/// plus manifest) to check the fixture test harness and the `hfswalk`
/// example. Expected values come from the builder inputs, not the reader.
/// Run with `HFS_SYNTH_FIXTURE_DIR=<dir> cargo test -- --ignored`.
#[test]
#[ignore]
fn write_synthetic_fixture() {
    use sha2::{Digest, Sha256};
    let Some(dir) = std::env::var_os("HFS_SYNTH_FIXTURE_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let img = standard(false, false, false, false).image;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&img).unwrap();
    std::fs::write(dir.join("hfsplus-synthetic.img.gz"), gz.finish().unwrap()).unwrap();
    let sha = |d: &[u8]| -> String {
        Sha256::digest(d)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let hex = |d: &[u8]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
    let mut finder = b"TEXTttxt".to_vec();
    finder.resize(32, 0);
    let file = |path: &str, data: &[u8]| serde_json::json!({"path": path, "type": "file", "size": data.len(), "sha256": sha(data)});
    let mut hello = file("hello.txt", HELLO);
    hello["xattrs"] = serde_json::json!({
        "com.apple.FinderInfo": hex(&finder),
        "com.apple.ResourceFork": hex(&(0..100u8).collect::<Vec<_>>()),
        "user.test": hex(b"abc"),
        "user.big": hex(&xattr_big()),
    });
    let mut hl1 = file("hl1", b"shared content\n");
    hl1["inode"] = 21.into();
    hl1["nlink"] = 2.into();
    let mut hl2 = hl1.clone();
    hl2["path"] = "hl2".into();
    let mut big = file("big.z", &big_z_data());
    big["compressed"] = true.into();
    big["xattrs"] = serde_json::json!({"user.keep": hex(b"1")});
    let entries = vec![
        hello,
        serde_json::json!({"path": "Cafe\u{301}", "type": "dir"}),
        file("Cafe\u{301}/inner.bin", &inner_data()),
        serde_json::json!({"path": "link", "type": "symlink", "target": "hello.txt"}),
        hl1,
        hl2,
        serde_json::json!({"path": "dlink", "type": "dir"}),
        file("dlink/deep.txt", b"deep\n"),
        file("z.txt", b"compressed inline content\n"),
        big,
        file("v.lzvn", &lzvn_data()),
        file("many/f42", b"file 42\n"),
    ];
    let manifest = serde_json::json!({
        "name": "hfsplus-synthetic", "fs": "hfsplus", "case_sensitive": false,
        "volume_name": "TestVol", "entries": entries,
    });
    std::fs::write(
        dir.join("hfsplus-synthetic.manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}
