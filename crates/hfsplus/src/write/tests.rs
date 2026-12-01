//! Write tests on copies of the macOS-made fixtures (`tests/fixtures`).
//! Every test ends with the offline consistency check and a re-open with
//! the read-only reader.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use orchardfs_partition::{scan, VolumeKind};
use orchardfs_vfs::{
    resolve_path, BlockDevice, Error, FileDevice, FileKind, Filesystem, FilesystemMut,
    SetAttributes, SubDevice, WritableBlockDevice,
};

use super::{check_volume, write_refusal, HfsPlusMut};
use crate::HfsPlus;

const FIXTURES: [&str; 3] = ["hfsplus-basic", "hfsplus-journaled", "hfsx-cs"];

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

/// The volume of a fixture, in memory.
fn volume_bytes(name: &str) -> Option<Vec<u8>> {
    let gz = File::open(fixtures_dir().join(format!("{name}.img.gz"))).ok()?;
    let mut disk = Vec::new();
    io::copy(&mut flate2::read::MultiGzDecoder::new(gz), &mut disk).ok()?;
    let dev = Mem::new(disk.clone());
    let v = scan(&dev)
        .ok()?
        .into_iter()
        .find(|v| matches!(v.kind, VolumeKind::HfsPlus | VolumeKind::Hfsx))?;
    Some(disk[v.offset as usize..(v.offset + v.len) as usize].to_vec())
}

/// A writable temp-file copy of a fixture volume.
struct Img {
    _tmp: tempfile::NamedTempFile,
    path: PathBuf,
}

impl Img {
    fn new(name: &str) -> Option<Self> {
        let bytes = volume_bytes(name)?;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        io::Write::write_all(&mut tmp, &bytes).unwrap();
        let path = tmp.path().to_path_buf();
        Some(Self { _tmp: tmp, path })
    }

    fn rw(&self) -> Arc<dyn WritableBlockDevice> {
        let f = FileDevice::open_rw(&self.path).unwrap();
        let len = f.size();
        Arc::new(SubDevice::new(f, 0, len).unwrap())
    }

    fn ro(&self) -> Arc<dyn BlockDevice> {
        Arc::new(FileDevice::open(&self.path).unwrap())
    }

    fn open(&self) -> HfsPlusMut {
        HfsPlusMut::open(self.rw()).unwrap()
    }

    fn reader(&self) -> HfsPlus {
        HfsPlus::open(self.ro()).unwrap()
    }

    fn assert_consistent(&self) {
        let p = check_volume(self.ro());
        assert!(p.is_empty(), "{p:#?}");
    }
}

fn each_fixture(mut f: impl FnMut(&str, Img)) {
    for name in FIXTURES {
        match Img::new(name) {
            Some(img) => f(name, img),
            None => eprintln!("note: fixture {name} missing; skipped"),
        }
    }
}

/// In-memory device.
struct Mem(Mutex<Vec<u8>>);

impl Mem {
    fn new(v: Vec<u8>) -> Self {
        Self(Mutex::new(v))
    }
}

impl BlockDevice for Mem {
    fn size(&self) -> u64 {
        self.0.lock().unwrap().len() as u64
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let d = self.0.lock().unwrap();
        let o = offset as usize;
        buf.copy_from_slice(
            d.get(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?,
        );
        Ok(())
    }
}

impl WritableBlockDevice for Mem {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let mut d = self.0.lock().unwrap();
        let o = offset as usize;
        d.get_mut(o..o + buf.len())
            .ok_or(io::ErrorKind::UnexpectedEof)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

fn read_all(fs: &dyn Filesystem, id: u64) -> Vec<u8> {
    let size = fs.metadata(id).unwrap().size as usize;
    let mut buf = vec![0u8; size];
    let mut done = 0;
    while done < size {
        let n = fs.read(id, done as u64, &mut buf[done..]).unwrap();
        assert!(n > 0);
        done += n;
    }
    buf
}

fn id_of(fs: &dyn Filesystem, path: &str) -> u64 {
    resolve_path(fs, path).unwrap().id
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn vh_u32(dev: &dyn BlockDevice, off: u64) -> u32 {
    let mut b = [0u8; 4];
    dev.read_exact_at(1024 + off, &mut b).unwrap();
    u32::from_be_bytes(b)
}

#[test]
fn fixtures_are_consistent_and_writable() {
    each_fixture(|name, img| {
        let p = check_volume(img.ro());
        assert!(p.is_empty(), "{name}: {p:#?}");
        assert_eq!(write_refusal(img.ro()), None, "{name}");
    });
}

#[test]
fn create_write_rename_remove_round_trip() {
    each_fixture(|name, img| {
        let before = std::fs::read(&img.path).unwrap();
        {
            let fs = img.open();
            // Reading only changes nothing.
            assert!(fs.lookup(fs.root(), "hello.txt").unwrap().is_some());
            fs.sync().unwrap();
        }
        assert!(
            std::fs::read(&img.path).unwrap() == before,
            "{name}: read-only session wrote"
        );

        let fs = img.open();
        let root = fs.root();
        let dir = fs.create_dir(root, "New Folder").unwrap();
        assert_eq!(dir.kind, FileKind::Directory);
        let f = fs.create_file(dir.id, "Caf\u{e9}.txt").unwrap();
        // NFD on disk; NFC and NFD lookups both find it.
        assert_eq!(f.name, "Cafe\u{301}.txt");
        assert!(fs.lookup(dir.id, "Cafe\u{301}.txt").unwrap().is_some());
        assert!(matches!(
            fs.create_file(dir.id, "Cafe\u{301}.txt"),
            Err(Error::AlreadyExists)
        ));
        let data = pattern(100_000, 1);
        assert_eq!(fs.write(f.id, 0, &data).unwrap(), data.len());
        // Write past the end: the gap reads as zeros.
        fs.write(f.id, 200_000, b"tail").unwrap();
        let got = read_all(&fs, f.id);
        assert_eq!(got.len(), 200_004);
        assert_eq!(&got[..100_000], &data[..]);
        assert!(got[100_000..200_000].iter().all(|&b| b == 0));
        assert_eq!(&got[200_000..], b"tail");
        fs.set_len(f.id, 50_000).unwrap();
        fs.set_len(f.id, 60_000).unwrap();
        let got = read_all(&fs, f.id);
        assert_eq!(&got[..50_000], &data[..50_000]);
        assert!(got[50_000..].iter().all(|&b| b == 0));
        // Names with ':' (stored as '/').
        let c = fs.create_file(root, "a:b").unwrap();
        assert_eq!(c.name, "a:b");
        assert!(matches!(
            fs.create_file(root, "a/b"),
            Err(Error::InvalidName(_))
        ));
        assert!(matches!(
            fs.create_file(root, ".."),
            Err(Error::InvalidName(_))
        ));
        // Rename and move.
        fs.rename(dir.id, "Café.txt", root, "moved.bin", false)
            .unwrap();
        assert!(fs.lookup(dir.id, "Café.txt").unwrap().is_none());
        let m = fs.lookup(root, "moved.bin").unwrap().unwrap();
        assert_eq!(m.id, f.id);
        // Case-only rename on a case-insensitive volume, rename over a file.
        fs.rename(root, "moved.bin", root, "Moved.BIN", false)
            .unwrap();
        let cs = fs.volume_info().case_sensitive;
        let probe = if cs { "Moved.BIN" } else { "moved.bin" };
        assert_eq!(fs.lookup(root, probe).unwrap().unwrap().name, "Moved.BIN");
        assert_eq!(fs.lookup(root, "moved.bin").unwrap().is_none(), cs);
        assert!(matches!(
            fs.rename(root, "a:b", root, "Moved.BIN", false),
            Err(Error::AlreadyExists)
        ));
        fs.rename(root, "a:b", root, "Moved.BIN", true).unwrap();
        assert_eq!(fs.lookup(root, "Moved.BIN").unwrap().unwrap().id, c.id);
        // A folder cannot go into itself.
        let sub = fs.create_dir(dir.id, "sub").unwrap();
        assert!(fs.rename(root, "New Folder", sub.id, "x", false).is_err());
        assert!(matches!(
            fs.remove(root, "New Folder"),
            Err(Error::NotEmpty)
        ));
        fs.remove(dir.id, "sub").unwrap();
        // Times and hidden flag.
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        fs.set_attributes(
            c.id,
            &SetAttributes {
                modified: Some(t),
                hidden: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        let md = fs.metadata(c.id).unwrap();
        assert_eq!(md.modified, Some(t));
        assert!(md.hidden);
        fs.unmount().unwrap();
        assert!(matches!(
            fs.create_file(root, "late"),
            Err(Error::ReadOnly(_))
        ));
        drop(fs);

        img.assert_consistent();
        let r = img.reader();
        assert!(r.warnings().is_empty(), "{name}: {:?}", r.warnings());
        assert!(r.lookup(r.root(), "New Folder").unwrap().is_some());
        assert_eq!(read_all(&r, id_of(&r, "Moved.BIN")), Vec::<u8>::new());
        assert!(r.lookup(r.root(), "a:b").unwrap().is_none());
        // Original content still there.
        assert_eq!(r.metadata(id_of(&r, "MiXeD-Case.TXT")).unwrap().size, 15);
        assert_eq!(write_refusal(img.ro()), None, "{name}");
    });
}

#[test]
fn mount_stamps_follow_the_research_recommendation() {
    each_fixture(|name, img| {
        let journaled = name != "hfsplus-basic";
        let fs = img.open();
        assert_eq!(fs.journaled(), journaled);
        let wc = vh_u32(&*img.ro(), 68);
        fs.create_file(fs.root(), "x").unwrap();
        let dev = img.ro();
        let attrs = vh_u32(&*dev, 4);
        assert_eq!(
            attrs & (1 << 8),
            0,
            "{name}: unmounted bit cleared while mounted"
        );
        assert_eq!(vh_u32(&*dev, 68), wc + 1);
        if journaled {
            assert_eq!(&vh_u32(&*dev, 8).to_be_bytes(), b"HFSJ");
            assert_eq!(
                attrs & (1 << 14),
                0,
                "{name}: no inconsistent bit in journal mode"
            );
        } else {
            assert_eq!(&vh_u32(&*dev, 8).to_be_bytes(), b"ORCH");
            assert_ne!(
                attrs & (1 << 14),
                0,
                "{name}: inconsistent bit in safe mode"
            );
            assert!(write_refusal(img.ro()).is_some());
        }
        fs.unmount().unwrap();
        let attrs = vh_u32(&*img.ro(), 4);
        assert_ne!(attrs & (1 << 8), 0);
        assert_eq!(attrs & (1 << 14), 0);
        img.assert_consistent();
    });
}

#[test]
fn many_files_grow_the_catalog_and_shrink_it_again() {
    let Some(img) = Img::new("hfsx-cs") else {
        return;
    };
    let fs = img.open();
    let dir = fs.create_dir(fs.root(), "bulk").unwrap();
    let names: Vec<String> = (0..2500)
        .map(|i| format!("file with a long name {i:05}.txt"))
        .collect();
    for (i, n) in names.iter().enumerate() {
        let e = fs.create_file(dir.id, n).unwrap();
        if i % 100 == 1 {
            fs.write(e.id, 0, n.as_bytes()).unwrap();
        }
    }
    // HFSX case-sensitive: a different case is a different name.
    fs.create_file(dir.id, "FILE WITH A LONG NAME 00000.TXT")
        .unwrap();
    fs.sync().unwrap();
    img.assert_consistent();
    assert_eq!(fs.read_dir(dir.id).unwrap().len(), 2501);
    for n in names.iter().step_by(2) {
        fs.remove(dir.id, n).unwrap();
    }
    fs.unmount().unwrap();
    img.assert_consistent();
    let r = img.reader();
    let d = id_of(&r, "bulk");
    assert_eq!(r.read_dir(d).unwrap().len(), 1251);
    assert!(r
        .lookup(d, "file with a long name 00100.txt")
        .unwrap()
        .is_none());
    assert_eq!(
        read_all(&r, id_of(&r, "bulk/file with a long name 00101.txt")),
        names[101].as_bytes()
    );
    assert_eq!(
        read_all(&r, id_of(&r, "bulk/file with a long name 00099.txt")).len(),
        0
    );
}

#[test]
fn case_insensitive_volume_rejects_case_duplicates() {
    let Some(img) = Img::new("hfsplus-journaled") else {
        return;
    };
    let fs = img.open();
    fs.create_file(fs.root(), "Readme").unwrap();
    assert!(matches!(
        fs.create_file(fs.root(), "README"),
        Err(Error::AlreadyExists)
    ));
    assert!(matches!(
        fs.create_dir(fs.root(), "readme"),
        Err(Error::AlreadyExists)
    ));
    fs.unmount().unwrap();
    img.assert_consistent();
}

#[test]
fn fragmented_file_uses_extents_overflow() {
    each_fixture(|name, img| {
        let fs = img.open();
        let root = fs.root();
        let a = fs.create_file(root, "fragmented").unwrap();
        let b = fs.create_file(root, "spacer").unwrap();
        let bs = fs.volume_info().block_size as usize;
        let mut expect = Vec::new();
        // Alternate one-block appends: every block of A is its own extent.
        for i in 0..30u32 {
            let chunk = pattern(bs, i);
            fs.write(a.id, expect.len() as u64, &chunk).unwrap();
            expect.extend_from_slice(&chunk);
            fs.write(b.id, u64::from(i) * bs as u64, &pattern(bs, 1000 + i))
                .unwrap();
        }
        assert_eq!(read_all(&fs, a.id), expect);
        fs.sync().unwrap();
        img.assert_consistent();
        // Shrink back below eight extents: overflow records go away.
        fs.set_len(a.id, 5 * bs as u64 + 7).unwrap();
        expect.truncate(5 * bs + 7);
        fs.sync().unwrap();
        img.assert_consistent();
        assert_eq!(read_all(&fs, a.id), expect);
        // Grow again, then delete it with its overflow extents.
        for i in 0..12u32 {
            fs.write(a.id, expect.len() as u64, &pattern(bs, 50 + i))
                .unwrap();
            expect.extend_from_slice(&pattern(bs, 50 + i));
            fs.write(b.id, (30 + u64::from(i)) * bs as u64, b"x")
                .unwrap();
        }
        assert_eq!(read_all(&fs, a.id), expect);
        fs.unmount().unwrap();
        img.assert_consistent();
        let r = img.reader();
        assert_eq!(read_all(&r, id_of(&r, "fragmented")), expect, "{name}");
        drop(r);
        let fs = img.open();
        fs.remove(fs.root(), "fragmented").unwrap();
        fs.unmount().unwrap();
        img.assert_consistent();
    });
}

#[test]
fn compressed_file_is_rewritten_uncompressed() {
    each_fixture(|name, img| {
        let fs = img.open();
        let id = id_of(&fs, "compressed/compressed-large.txt");
        let mut expect = read_all(&fs, id);
        assert!(expect.len() > 1_000_000);
        fs.write(id, 10, b"PATCHED").unwrap();
        expect[10..17].copy_from_slice(b"PATCHED");
        assert_eq!(read_all(&fs, id), expect);
        assert!(fs.get_xattr(id, "com.apple.decmpfs").unwrap().is_none());
        fs.unmount().unwrap();
        img.assert_consistent();
        let r = img.reader();
        assert_eq!(read_all(&r, id), expect, "{name}");
        assert!(r
            .list_xattrs(id)
            .unwrap()
            .iter()
            .all(|x| x != "com.apple.ResourceFork"));
    });
}

#[test]
fn removing_files_with_attributes_resource_forks_and_hard_links() {
    each_fixture(|name, img| {
        let fs = img.open();
        let root = fs.root();
        let hello = read_all(&fs, id_of(&fs, "hello.txt"));
        for n in [
            "empty.txt",
            "rsrc.txt",
            "hidden.txt",
            "hard-a.txt",
            "link-to-hello",
        ] {
            fs.remove(root, n)
                .unwrap_or_else(|e| panic!("{name}: remove {n}: {e}"));
        }
        // The other hard link still reads the shared data.
        let b = id_of(&fs, "hard-b.txt");
        assert_eq!(fs.metadata(b).unwrap().link_count, 1);
        let data = read_all(&fs, b);
        fs.sync().unwrap();
        img.assert_consistent();
        // Write through the remaining link, then remove the last one.
        fs.write(b, 0, b"changed").unwrap();
        assert_eq!(&read_all(&fs, b)[..7], b"changed");
        assert_eq!(read_all(&fs, b).len(), data.len().max(7));
        fs.remove(root, "hard-b.txt").unwrap();
        fs.unmount().unwrap();
        img.assert_consistent();
        let r = img.reader();
        assert_eq!(read_all(&r, id_of(&r, "hello.txt")), hello);
        assert!(r.lookup(r.root(), "hard-b.txt").unwrap().is_none());
    });
}

#[test]
fn failed_operations_change_nothing() {
    let Some(img) = Img::new("hfsplus-basic") else {
        return;
    };
    let fs = img.open();
    let root = fs.root();
    let f = fs.create_file(root, "big").unwrap();
    let free = fs.volume_info().free_bytes;
    // More than the free space: NoSpace, nothing allocated.
    assert!(matches!(
        fs.set_len(f.id, free + (1 << 20)),
        Err(Error::NoSpace)
    ));
    assert_eq!(fs.volume_info().free_bytes, free);
    assert_eq!(fs.metadata(f.id).unwrap().size, 0);
    assert!(matches!(fs.remove(root, "missing"), Err(Error::NotFound)));
    assert!(matches!(fs.write(root, 0, b"x"), Err(Error::IsADirectory)));
    let link = id_of(&fs, "abs-link");
    assert!(matches!(
        fs.write(link, 0, b"x"),
        Err(Error::Unsupported(_))
    ));
    // Hidden system entries cannot be touched.
    assert!(fs.remove(root, ".HFS+ Private Directory Data\r").is_err());
    let listed: Vec<u64> = fs.read_dir(root).unwrap().iter().map(|e| e.id).collect();
    for id in 16..20u64 {
        if !listed.contains(&id) {
            assert!(fs.write(id, 0, b"x").is_err(), "hidden node {id} writable");
            assert!(fs.set_attributes(id, &SetAttributes::default()).is_err());
        }
    }
    fn send_sync<T: Send + Sync>() {}
    send_sync::<HfsPlusMut>();
    assert!(fs.read_only_reason().is_none());
    fs.unmount().unwrap();
    img.assert_consistent();
}

#[test]
fn corruption_makes_the_volume_read_only() {
    let Some(img) = Img::new("hfsplus-journaled") else {
        return;
    };
    let fs = img.open();
    let dir = id_of(&fs, "many");
    fs.create_file(fs.root(), "before").unwrap();
    fs.sync().unwrap();
    // Scribble over the catalog file under the writer's feet.
    let raw = img.rw();
    let mut vh = [0u8; 512];
    raw.read_exact_at(1024, &mut vh).unwrap();
    let start = u32::from_be_bytes(vh[272 + 16..272 + 20].try_into().unwrap());
    let bs = u32::from_be_bytes(vh[40..44].try_into().unwrap());
    let catalog = u64::from(start) * u64::from(bs);
    for n in 1..60u64 {
        raw.write_all_at(catalog + n * 4096 + 10, &[0xFF, 0xFF])
            .unwrap();
    }
    let r = fs.create_file(dir, "after");
    assert!(matches!(r, Err(Error::Corrupt(_))), "{r:?}");
    assert!(fs.read_only_reason().is_some());
    assert!(matches!(
        fs.create_file(fs.root(), "x"),
        Err(Error::ReadOnly(_))
    ));
}

#[test]
fn refusals() {
    let Some(img) = Img::new("hfsplus-basic") else {
        return;
    };
    let dev = img.rw();
    // Inconsistent bit.
    let mut a = [0u8; 4];
    dev.read_exact_at(1024 + 4, &mut a).unwrap();
    let attrs = u32::from_be_bytes(a);
    dev.write_all_at(1028, &(attrs | 1 << 14).to_be_bytes())
        .unwrap();
    assert!(write_refusal(img.ro()).unwrap().contains("inconsistent"));
    assert!(matches!(
        HfsPlusMut::open(img.rw()),
        Err(Error::ReadOnly(_))
    ));
    // Not cleanly unmounted, non-journaled.
    dev.write_all_at(1028, &(attrs & !(1 << 8)).to_be_bytes())
        .unwrap();
    assert!(write_refusal(img.ro()).unwrap().contains("cleanly"));
    dev.write_all_at(1028, &attrs.to_be_bytes()).unwrap();
    assert_eq!(write_refusal(img.ro()), None);
    // Time Machine marker.
    let fs = img.open();
    fs.create_file(fs.root(), ".com.apple.timemachine.supported")
        .unwrap();
    fs.unmount().unwrap();
    drop(fs);
    assert!(write_refusal(img.ro()).unwrap().contains("Time Machine"));
}

/// A write `(offset, data)` or a flush (`None`).
type LogEntry = Option<(u64, Vec<u8>)>;

/// Device that records every write and flush.
struct Recorder {
    mem: Mem,
    log: Mutex<Vec<LogEntry>>,
}

impl BlockDevice for Recorder {
    fn size(&self) -> u64 {
        self.mem.size()
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.mem.read_exact_at(offset, buf)
    }
}

impl WritableBlockDevice for Recorder {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.log.lock().unwrap().push(Some((offset, buf.to_vec())));
        self.mem.write_all_at(offset, buf)
    }
    fn flush(&self) -> io::Result<()> {
        self.log.lock().unwrap().push(None);
        Ok(())
    }
}

/// Apply the first `n` logged writes to `base`.
fn prefix(base: &[u8], log: &[LogEntry], n: usize) -> Vec<u8> {
    let mut img = base.to_vec();
    for (off, data) in log[..n].iter().flatten() {
        img[*off as usize..*off as usize + data.len()].copy_from_slice(data);
    }
    img
}

#[test]
fn journal_transactions_replay_with_orchards_replayer() {
    for name in ["hfsplus-journaled", "hfsx-cs"] {
        let Some(base) = volume_bytes(name) else {
            continue;
        };
        let rec = Arc::new(Recorder {
            mem: Mem::new(base.clone()),
            log: Mutex::new(Vec::new()),
        });
        let fs = HfsPlusMut::open(rec.clone()).unwrap();
        fs.create_file(fs.root(), "mount").unwrap();
        fs.sync().unwrap();
        let synced_at = rec.log.lock().unwrap().len();
        let d = fs.create_dir(fs.root(), "committed").unwrap();
        let f = fs.create_file(d.id, "data.bin").unwrap();
        fs.write(f.id, 0, &pattern(70_000, 9)).unwrap();
        fs.sync().unwrap();
        drop(fs);
        let log = rec.log.lock().unwrap().clone();
        // The cut right after the journal header write that commits the
        // transaction (second flush of the commit): home blocks unwritten.
        let flushes: Vec<usize> = log
            .iter()
            .enumerate()
            .skip(synced_at)
            .filter(|(_, e)| e.is_none())
            .map(|(i, _)| i)
            .collect();
        assert!(flushes.len() >= 4, "{name}: {} flushes", flushes.len());
        let committed = prefix(&base, &log, flushes[1]);
        let r = HfsPlus::open(Arc::new(Mem::new(committed.clone()))).unwrap();
        assert!(r.journal_replayed(), "{name}: {:?}", r.warnings());
        let got = read_all(&r, id_of(&r, "committed/data.bin"));
        assert_eq!(got, pattern(70_000, 9), "{name}");
        // The replayed volume is consistent.
        let mut w = Vec::new();
        let dev: Arc<dyn BlockDevice> = Arc::new(Mem::new(committed));
        let vh = crate::volume::read_at(&*dev, 1024).unwrap();
        let overlay = crate::journal::replay(&dev, &vh, &mut w).unwrap();
        let p = check_volume(Arc::new(overlay));
        assert!(p.is_empty(), "{name}: {p:#?}");
        // Every cut point gives a consistent volume: old or new state.
        for cut in synced_at..=log.len() {
            let img = prefix(&base, &log, cut);
            let dev: Arc<dyn BlockDevice> = Arc::new(Mem::new(img));
            let vh = crate::volume::read_at(&*dev, 1024).unwrap();
            let mut w = Vec::new();
            let view: Arc<dyn BlockDevice> = match crate::journal::replay(&dev, &vh, &mut w) {
                Some(o) => Arc::new(o),
                None => dev.clone(),
            };
            let p = check_volume(view.clone());
            assert!(p.is_empty(), "{name} cut {cut}: {p:#?}");
            let r = HfsPlus::open(view).unwrap();
            if let Some(e) = r.lookup(r.root(), "committed").unwrap() {
                if let Some(f) = r.lookup(e.id, "data.bin").unwrap() {
                    let got = read_all(&r, f.id);
                    assert!(
                        got.is_empty() || got == pattern(70_000, 9),
                        "{name} cut {cut}"
                    );
                }
            }
        }
        // Recovery without changes (open, unmount) leaves a clean volume.
        let dev = Arc::new(Mem::new(prefix(&base, &log, flushes[1])));
        let fs = HfsPlusMut::open(dev.clone()).unwrap();
        fs.unmount().unwrap();
        drop(fs);
        assert_ne!(
            vh_u32(&*dev, 4) & (1 << 8),
            0,
            "{name}: clean after recovery"
        );
        assert!(check_volume(dev.clone()).is_empty());
        // A journal dirty at open is replayed to disk first, then written.
        let committed = prefix(&base, &log, flushes[1]);
        let dev = Arc::new(Mem::new(committed));
        let fs = HfsPlusMut::open(dev.clone()).unwrap();
        assert!(fs.lookup(fs.root(), "committed").unwrap().is_some());
        fs.create_file(fs.root(), "after replay").unwrap();
        fs.unmount().unwrap();
        drop(fs);
        let p = check_volume(dev);
        assert!(p.is_empty(), "{name}: {p:#?}");
    }
}

#[test]
fn safe_mode_cut_points_leave_old_or_new_state() {
    let Some(base) = volume_bytes("hfsplus-basic") else {
        return;
    };
    let rec = Arc::new(Recorder {
        mem: Mem::new(base.clone()),
        log: Mutex::new(Vec::new()),
    });
    let fs = HfsPlusMut::open(rec.clone()).unwrap();
    fs.create_file(fs.root(), "one").unwrap();
    fs.sync().unwrap();
    let synced_at = rec.log.lock().unwrap().len();
    fs.create_file(fs.root(), "two").unwrap();
    fs.unmount().unwrap();
    drop(fs);
    let log = rec.log.lock().unwrap().clone();
    // At every flush point the volume is marked dirty (fsck will run) or
    // fully consistent.
    for cut in synced_at..=log.len() {
        if cut < log.len() && log[cut].is_some() {
            continue;
        }
        let img = prefix(&base, &log, cut);
        let dev: Arc<dyn BlockDevice> = Arc::new(Mem::new(img));
        let attrs = vh_u32(&*dev, 4);
        let p = check_volume(dev);
        if attrs & (1 << 8) != 0 {
            assert!(p.is_empty(), "cut {cut}: {p:#?}");
        } else {
            assert_ne!(
                attrs & (1 << 14),
                0,
                "cut {cut}: dirty without the inconsistent bit"
            );
        }
    }
}

#[test]
fn checker_reports_planted_errors() {
    let Some(img) = Img::new("hfsplus-journaled") else {
        return;
    };
    let fs = img.open();
    let inode = id_of(&fs, "hard-b.txt") as u32;
    let data = id_of(&fs, "data") as u32;
    fs.write_lock()
        .run(|w, _| {
            let mut e = w.entry_by_id(inode)?;
            let c = u32::from_be_bytes(e.rec[44..48].try_into().unwrap());
            e.rec[44..48].copy_from_slice(&(c + 1).to_be_bytes());
            w.save_entry(&e)?;
            let mut d = w.entry_by_id(data)?;
            d.rec[4..8].copy_from_slice(&7u32.to_be_bytes());
            w.save_entry(&d)
        })
        .unwrap();
    // A block marked used that no fork owns.
    fs.write_lock()
        .run(|w, _| {
            let mut f = w.record_fork(&[0u8; 248], crate::fork::DATA_FORK, 999_999)?;
            w.grow_fork(&mut f, 1, 1).map(|_| ())
        })
        .unwrap();
    fs.unmount().unwrap();
    let p = check_volume(img.ro()).join(
        "
",
    );
    assert!(p.contains("link count"), "{p}");
    assert!(p.contains("valence 7"), "{p}");
    assert!(p.contains("bitmap says used"), "{p}");
}
