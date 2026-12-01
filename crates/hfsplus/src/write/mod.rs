//! Opt-in HFS+ / HFSX write support.
//!
//! # API (stable; other crates code against it)
//!
//! ```ignore
//! use orchardfs_hfsplus::{HfsPlus, HfsPlusMut, write_refusal, check_volume};
//!
//! // Why a volume must stay read-only (None: writing is allowed).
//! pub fn write_refusal(dev: Arc<dyn BlockDevice>) -> Option<String>;
//!
//! // Open for writing. Err(Error::ReadOnly(reason)) when refused.
//! // A dirty journal last written by macOS ('HFSJ') is replayed to the
//! // disk first, as macOS does at mount.
//! impl HfsPlus { pub fn open_writable(dev: Arc<dyn WritableBlockDevice>) -> Result<HfsPlusMut>; }
//! impl HfsPlusMut { pub fn open(dev: Arc<dyn WritableBlockDevice>) -> Result<HfsPlusMut>; }
//!
//! // HfsPlusMut: Filesystem + FilesystemMut + Send + Sync.
//! impl HfsPlusMut {
//!     pub fn journaled(&self) -> bool;               // journal mode vs safe mode
//!     pub fn read_only_reason(&self) -> Option<String>; // set after a fatal error or unmount
//!     pub fn warnings(&self) -> Vec<String>;
//! }
//!
//! // Offline consistency check (a subset of fsck_hfs): problems found.
//! pub fn check_volume(dev: Arc<dyn BlockDevice>) -> Vec<String>;
//! ```
//!
//! Semantics:
//! * Nothing is written until the first changing call; then the volume is
//!   marked mounted (see below). A volume that is only read stays as it
//!   was, except: a journaled volume opened after a crash (unmounted bit
//!   clear) is marked clean by `unmount`, as macOS does.
//! * Every `FilesystemMut` call is atomic: it completes or changes nothing
//!   (a failed call is rolled back in memory). File data is written to the
//!   device during the call; metadata is kept in memory.
//! * [`FilesystemMut::sync`] makes every earlier call durable, crash-safe.
//!   The writer also commits by itself when enough metadata is pending.
//!   Calls not synced may be lost in a crash (never half-applied).
//! * [`FilesystemMut::unmount`] syncs and marks the volume cleanly
//!   unmounted. Then every changing call fails with `Error::ReadOnly`.
//! * `Error::Corrupt` or `Error::Io` while changing the volume: the call is
//!   rolled back, uncommitted changes are dropped, and the volume becomes
//!   read-only (reads keep working, `read_only_reason` says why).
//! * Names come from Windows in any normalization; they are stored
//!   decomposed (TN1150), `:` as `/`. `/` and NUL are invalid. Uniqueness
//!   follows the volume (case-insensitive on HFS+ and HFSX `0xCF`, binary
//!   on HFSX `0xBC`).
//! * Symbolic links, devices and hard link records are read-only;
//!   removing a file hard link updates the link chain and link count;
//!   directory hard links cannot be removed or moved. Writing to a
//!   compressed file stores it uncompressed. Extended attributes and
//!   resource forks are not written (they are deleted with their file).
//!
//! # Design (see `org/research/hfs-write.md`)
//!
//! * **Journal mode** (journaled volumes): `lastMountedVersion = 'HFSJ'`,
//!   unmounted bit cleared at mount and set at clean unmount; each commit
//!   is one journal transaction in Apple's format, written in this order:
//!   data + journal blocks, flush, journal header `end`, flush, home
//!   locations, flush, journal header `start`, flush ([`journal`]).
//! * **Safe mode** (non-journaled volumes): `lastMountedVersion = 'ORCH'`,
//!   unmounted bit cleared and inconsistent bit (14) set while mounted,
//!   reversed at clean unmount; commits write data, bitmap, B-trees and
//!   volume headers in that order with a flush after each. After a crash
//!   macOS runs a full `fsck_hfs` repair.
//! * Blocks freed by uncommitted changes are never reused before the
//!   commit ([`alloc`]); metadata units live in [`store`] until committed.

pub(crate) mod alloc;
pub(crate) mod btree;
mod check;
pub(crate) mod journal;
mod ops;
pub(crate) mod store;
mod writer;

#[cfg(test)]
mod tests;

use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use orchardfs_vfs::{
    BlockDevice, DirEntry, Error, Filesystem, FilesystemMut, Metadata, NodeId, Result,
    SetAttributes, VolumeInfo, WritableBlockDevice,
};

use crate::bytes::corrupt;
use crate::catalog::ROOT_FOLDER_ID;
use crate::fork::{Fork, DATA_FORK};
use crate::volume::{self, parse_extents, ForkData, VolumeHeader};
use crate::HfsPlus;

use alloc::Bitmap;
use btree::{Tree, TreeKind, ATTR_BAD_CLOSE, ATTR_BIG_KEYS, ATTR_VARIABLE_INDEX_KEYS};
use journal::{JournalInfo, JournalWriter};
use store::Store;
use writer::{
    extents_key, Mode, WState, Writer, ATTR_INCONSISTENT, ATTR_UNMOUNTED, MOUNT_HFSJ, MOUNT_ORCH,
    VH_ATTRIBUTES, VH_LAST_MOUNTED, VH_WRITE_COUNT,
};

pub use check::check_volume;

const ATTR_JOURNALED: u32 = 1 << 13;
/// Volume attribute bits a writable volume may have.
const ALLOWED_ATTRS: u32 = ATTR_UNMOUNTED | (1 << 9) | (1 << 10) | ATTR_JOURNALED | (1 << 31);
const MOUNT_FSK: u32 = u32::from_be_bytes(*b"FSK!");
const ALLOCATION_FILE_ID: u32 = 6;
const CATALOG_KEY_CASE_FOLDING: u8 = 0xCF;
const CATALOG_KEY_BINARY: u8 = 0xBC;
const TIME_MACHINE_MARKERS: [&str; 2] = ["Backups.backupdb", ".com.apple.timemachine.supported"];

/// Read-only device seen as writable (writes fail), for inspection.
struct ReadOnlyDev(Arc<dyn BlockDevice>);

impl BlockDevice for ReadOnlyDev {
    fn size(&self) -> u64 {
        self.0.size()
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.0.read_exact_at(offset, buf)
    }
}

impl WritableBlockDevice for ReadOnlyDev {
    fn write_all_at(&self, _: u64, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Why `dev` must stay read-only, or `None` when it may be written.
/// Reads the whole allocation bitmap (one pass).
pub fn write_refusal(dev: Arc<dyn BlockDevice>) -> Option<String> {
    inspect(&dev).err()
}

struct Inspection {
    journal: Option<JournalInfo>,
    needs_replay: bool,
}

fn attr_names(bits: u32) -> String {
    let names = [
        (7, "hardware lock"),
        (11, "boot volume inconsistent"),
        (12, "catalog node IDs reused"),
        (14, "inconsistent (needs First Aid)"),
        (15, "software lock"),
        (30, "content protection"),
    ];
    let mut out: Vec<String> = Vec::new();
    for b in 0..32 {
        if bits & (1 << b) != 0 {
            let n = names
                .iter()
                .find(|(i, _)| *i == b)
                .map_or("unknown", |(_, n)| n);
            out.push(format!("bit {b} ({n})"));
        }
    }
    out.join(", ")
}

/// Check every refusal rule (plan, "Refuse writing when"; research (a)1).
fn inspect(dev: &Arc<dyn BlockDevice>) -> std::result::Result<Inspection, String> {
    let mut sig = [0u8; 2];
    dev.read_exact_at(1024, &mut sig)
        .map_err(|e| format!("volume header unreadable: {e}"))?;
    if &sig == b"BD" {
        return Err("HFS wrapper volumes are not supported for writing".into());
    }
    let vh =
        volume::read_at(&**dev, 1024).map_err(|e| format!("primary volume header invalid: {e}"))?;
    let mut raw = [0u8; 512];
    dev.read_exact_at(1024, &mut raw)
        .map_err(|e| e.to_string())?;
    let version = u16::from_be_bytes([raw[2], raw[3]]);
    if version != if vh.is_hfsx() { 5 } else { 4 } {
        return Err(format!(
            "volume header version {version} is not supported for writing"
        ));
    }
    let bad = vh.attributes & !ALLOWED_ATTRS;
    if bad != 0 {
        return Err(format!(
            "volume attributes not supported for writing: {}",
            attr_names(bad)
        ));
    }
    if vh.last_mounted_version == MOUNT_FSK {
        return Err("fsck_hfs could not repair this volume (last mounted by 'FSK!')".into());
    }
    let bs = u64::from(vh.block_size);
    if bs % 512 != 0 {
        return Err(format!("block size {bs} is not a multiple of 512"));
    }
    let fs_size = u64::from(vh.total_blocks) * bs;
    if dev.size() < fs_size || fs_size < 8 * bs.max(4096) {
        return Err("volume size does not match its partition".into());
    }
    let mut needs_replay = false;
    let journal = if vh.journaled() {
        let info = journal::read_info(&**dev, &vh).map_err(|e| format!("journal: {e}"))?;
        if u64::from(vh.block_size) < info.jhdr_size {
            return Err("allocation block smaller than the journal block size".into());
        }
        if !dev.size().is_multiple_of(info.jhdr_size) {
            return Err("partition size is not a multiple of the journal block size".into());
        }
        if info.start != info.end {
            if vh.last_mounted_version != MOUNT_HFSJ {
                return Err(
                    "the journal has unfinished transactions not written by macOS; connect the drive to a Mac first"
                        .into(),
                );
            }
            let mut w = Vec::new();
            match crate::journal::replay(dev, &vh, &mut w) {
                Some(_) if !w.iter().any(|x| x.contains("stopped")) => needs_replay = true,
                _ => {
                    return Err(format!(
                        "the journal has unfinished transactions that cannot be replayed: {}",
                        w.join("; ")
                    ))
                }
            }
        }
        Some(info)
    } else {
        if vh.attributes & ATTR_UNMOUNTED == 0 {
            return Err(
                "the volume was not cleanly unmounted; run First Aid on a Mac first".into(),
            );
        }
        None
    };
    // Structure checks on the volume as it is after any journal replay.
    let view: Arc<dyn BlockDevice> = if needs_replay {
        let mut w = Vec::new();
        Arc::new(crate::journal::replay(dev, &vh, &mut w).ok_or("journal replay failed")?)
    } else {
        dev.clone()
    };
    let vh = volume::read_at(&*view, 1024).map_err(|e| format!("volume header: {e}"))?;
    let reader = HfsPlus::from_header(view.clone(), vh.clone(), Vec::new())
        .map_err(|e| format!("volume cannot be read: {e}"))?;
    if let Some(w) = reader.warnings().first() {
        return Err(w.clone());
    }
    for name in TIME_MACHINE_MARKERS {
        if reader
            .child_id(ROOT_FOLDER_ID, name)
            .ok()
            .flatten()
            .is_some()
        {
            return Err("Time Machine backup volumes are read-only".into());
        }
    }
    let store = Store::new(Arc::new(ReadOnlyDev(view)), 512);
    let st = load_state(&store, &vh, reader.case_sensitive).map_err(|e| e.to_string())?;
    check_trees(&store, &st, vh.is_hfsx()).map_err(|e| e.to_string())?;
    let free = st.bitmap.count_free(&store).map_err(|e| e.to_string())?;
    if free != u64::from(vh.free_blocks) {
        return Err(format!(
            "free block count {} does not match the allocation bitmap ({free}); run First Aid on a Mac",
            vh.free_blocks
        ));
    }
    let last = vh.total_blocks - 1;
    for b in [0, last] {
        if !st
            .bitmap
            .is_allocated(&store, b)
            .map_err(|e| e.to_string())?
        {
            return Err(format!(
                "allocation block {b} is marked free; run First Aid on a Mac"
            ));
        }
    }
    if free * 100 < u64::from(vh.total_blocks) {
        return Err("less than 1% of the volume is free".into());
    }
    let next_cnid = u32::from_be_bytes([raw[64], raw[65], raw[66], raw[67]]);
    if next_cnid >= 0xFFFF_0000 {
        return Err("catalog node IDs nearly exhausted".into());
    }
    Ok(Inspection {
        journal,
        needs_replay,
    })
}

/// Trees and bitmap from the volume header.
fn load_state(store: &Store, vh: &VolumeHeader, case_sensitive: bool) -> Result<WState> {
    let bs = vh.block_size;
    let inline = |fd: &ForkData| -> Vec<volume::Extent> {
        fd.extents
            .iter()
            .take_while(|e| e.count > 0)
            .copied()
            .collect()
    };
    let ext = Tree::open(
        store,
        TreeKind::Extents,
        bs,
        inline(&vh.extents_file),
        false,
    )?;
    let full = |fd: &ForkData, id: u32| -> Result<Vec<volume::Extent>> {
        let f = Fork::build(fd, bs, |start| {
            ext.find(store, &extents_key(DATA_FORK, id, start))?
                .map(|(_, d)| parse_extents(&d))
                .transpose()
        })?;
        let ext: Vec<volume::Extent> = f.extents().to_vec();
        let sum: u64 = ext.iter().map(|e| u64::from(e.count)).sum();
        if sum != u64::from(fd.total_blocks) {
            return Err(corrupt(format!(
                "special file {id}: extents do not cover totalBlocks"
            )));
        }
        Ok(ext)
    };
    let cat = Tree::open(
        store,
        TreeKind::Catalog,
        bs,
        full(&vh.catalog_file, writer::CATALOG_FILE_ID)?,
        case_sensitive,
    )?;
    let attr = if vh.attributes_file.extents[0].count == 0 {
        None
    } else {
        Some(Tree::open(
            store,
            TreeKind::Attributes,
            bs,
            full(&vh.attributes_file, writer::ATTRIBUTES_FILE_ID)?,
            false,
        )?)
    };
    let mut raw = [0u8; 80];
    store.read(1024 + 112, &mut raw)?;
    let alloc_fd = ForkData::parse(&raw)?;
    let alloc_ext = full(&alloc_fd, ALLOCATION_FILE_ID)?;
    let bitmap = Bitmap {
        extents: alloc_ext,
        block_size: bs,
        total_blocks: vh.total_blocks,
        quarantine: Default::default(),
    };
    let need = u64::from(vh.total_blocks).div_ceil(8);
    if bitmap
        .extents
        .iter()
        .map(|e| u64::from(e.count))
        .sum::<u64>()
        * u64::from(bs)
        < need
    {
        return Err(corrupt("allocation file smaller than the volume"));
    }
    Ok(WState {
        ext,
        cat,
        attr,
        bitmap,
    })
}

/// B-tree features the writer supports, and node maps that add up.
fn check_trees(store: &Store, st: &WState, hfsx: bool) -> Result<()> {
    let mut trees = vec![&st.ext, &st.cat];
    trees.extend(st.attr.as_ref());
    for t in trees {
        let h = t.header(store)?;
        let name = format!("{:?} B-tree", t.kind);
        if h.attributes & ATTR_BAD_CLOSE != 0 {
            return Err(Error::Unsupported(format!(
                "{name} was not closed properly"
            )));
        }
        let want = match t.kind {
            TreeKind::Extents => ATTR_BIG_KEYS,
            _ => ATTR_BIG_KEYS | ATTR_VARIABLE_INDEX_KEYS,
        };
        if h.attributes != want {
            return Err(Error::Unsupported(format!(
                "{name} attributes 0x{:x}",
                h.attributes
            )));
        }
        if h.btree_type != 0 {
            return Err(Error::Unsupported(format!("{name} type {}", h.btree_type)));
        }
        let max_key = match t.kind {
            TreeKind::Extents => 10,
            TreeKind::Catalog => 516,
            TreeKind::Attributes => 266,
        };
        if h.max_key_len != max_key {
            return Err(Error::Unsupported(format!(
                "{name} maximum key length {}",
                h.max_key_len
            )));
        }
        if t.kind == TreeKind::Catalog {
            let ok = if hfsx {
                [CATALOG_KEY_CASE_FOLDING, CATALOG_KEY_BINARY].contains(&h.key_compare_type)
            } else {
                [0, CATALOG_KEY_CASE_FOLDING].contains(&h.key_compare_type)
            };
            if !ok {
                return Err(Error::Unsupported(format!(
                    "catalog key compare type 0x{:x}",
                    h.key_compare_type
                )));
            }
        }
        if (h.root == 0) != (h.depth == 0) || u32::from(h.depth) > 8 {
            return Err(corrupt(format!(
                "{name}: root {} depth {}",
                h.root, h.depth
            )));
        }
        t.used_nodes(store)?;
    }
    Ok(())
}

enum State {
    Writable,
    ReadOnly(String),
    Unmounted,
}

struct Inner {
    reader: HfsPlus,
    w: Writer,
    state: State,
}

/// An HFS+ / HFSX volume opened for writing. See the module docs.
pub struct HfsPlusMut {
    inner: RwLock<Inner>,
}

impl HfsPlus {
    /// Open `dev` for writing; see [`HfsPlusMut::open`].
    pub fn open_writable(dev: Arc<dyn WritableBlockDevice>) -> Result<HfsPlusMut> {
        HfsPlusMut::open(dev)
    }
}

fn is_fatal(e: &Error) -> bool {
    matches!(e, Error::Corrupt(_) | Error::Io(_))
}

impl HfsPlusMut {
    /// Open `dev` (volume header at byte 1024) for writing.
    /// `Error::ReadOnly(reason)` when [`write_refusal`] refuses it.
    pub fn open(dev: Arc<dyn WritableBlockDevice>) -> Result<Self> {
        let ro: Arc<dyn BlockDevice> = dev.clone();
        let insp = inspect(&ro).map_err(Error::ReadOnly)?;
        let unit = insp.journal.as_ref().map_or(512, |j| j.jhdr_size);
        let store = Arc::new(Store::new(dev, unit));
        if insp.needs_replay {
            let vh = volume::read_at(&*store, 1024)?;
            journal::replay_to_disk(&store, &vh)?;
        }
        let vh = volume::read_at(&*store, 1024)?;
        let mode = match insp.journal {
            Some(_) => Mode::Journal(JournalWriter::new(journal::read_info(&*store, &vh)?)?),
            None => Mode::Safe,
        };
        let as_dev: Arc<dyn BlockDevice> = store.clone();
        let reader = HfsPlus::from_header(as_dev, vh.clone(), Vec::new())?;
        let st = load_state(&store, &vh, reader.case_sensitive)?;
        let mut hidden_root = reader.hidden_root.clone();
        hidden_root.sort_unstable();
        let protected_dirs: Vec<u32> = reader
            .private_files_dir
            .into_iter()
            .chain(reader.private_dirs_dir)
            .collect();
        let w = Writer {
            store,
            mode,
            st,
            block_size: vh.block_size,
            total_blocks: vh.total_blocks,
            hfsx: vh.is_hfsx(),
            mounted: false,
            dirty_at_open: vh.attributes & ATTR_UNMOUNTED == 0,
            op_quarantine: Default::default(),
            hidden_root,
            protected_dirs,
            private_files_dir: reader.private_files_dir,
        };
        Ok(Self {
            inner: RwLock::new(Inner {
                reader,
                w,
                state: State::Writable,
            }),
        })
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_lock(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// True in journal mode (journaled volume), false in safe mode.
    pub fn journaled(&self) -> bool {
        matches!(self.read().w.mode, Mode::Journal(_))
    }

    /// Why changes are refused now (after a fatal error or unmount).
    pub fn read_only_reason(&self) -> Option<String> {
        match &self.read().state {
            State::Writable => None,
            State::ReadOnly(r) => Some(r.clone()),
            State::Unmounted => Some("unmounted".into()),
        }
    }

    pub fn warnings(&self) -> Vec<String> {
        self.read().reader.warnings().to_vec()
    }
}

impl Inner {
    fn check_writable(&self) -> Result<()> {
        match &self.state {
            State::Writable => Ok(()),
            State::ReadOnly(r) => Err(Error::ReadOnly(r.clone())),
            State::Unmounted => Err(Error::ReadOnly("volume is unmounted".into())),
        }
    }

    fn reload(&mut self) -> Result<()> {
        let vh = self.w.vh()?;
        self.reader.reload(vh)
    }

    /// Turn a fatal error into read-only mode; returns the error.
    fn poison(&mut self, e: Error) -> Error {
        self.w.store.discard_all();
        self.w.st.bitmap.quarantine.clear();
        self.state = State::ReadOnly(format!("a write failed ({e}); the volume is read-only now"));
        let _ = self.reload();
        e
    }

    /// The first change of a session: mark the volume mounted on disk.
    fn mount(&mut self) -> Result<()> {
        if self.w.mounted {
            return Ok(());
        }
        let r = (|| {
            let w = &mut self.w;
            let mut attrs = w.vh_u32(VH_ATTRIBUTES)? & !ATTR_UNMOUNTED;
            let stamp = match w.mode {
                Mode::Journal(_) => MOUNT_HFSJ,
                Mode::Safe => {
                    attrs |= ATTR_INCONSISTENT;
                    MOUNT_ORCH
                }
            };
            w.set_vh_u32(VH_ATTRIBUTES, attrs)?;
            w.set_vh_u32(VH_LAST_MOUNTED, stamp)?;
            w.add_vh_u32(VH_WRITE_COUNT, 1)?;
            w.finish_op()?;
            w.commit_pending()?;
            w.store.flush()
        })();
        match r {
            Ok(()) => {
                self.w.mounted = true;
                self.reload().map_err(|e| self.poison(e))
            }
            Err(e) => Err(self.poison(e)),
        }
    }

    /// Run one changing operation atomically.
    fn run<T>(&mut self, mut f: impl FnMut(&mut Writer, &HfsPlus) -> Result<T>) -> Result<T> {
        self.check_writable()?;
        self.mount()?;
        for attempt in 0..2 {
            let snap = self.w.st.clone();
            self.w.op_quarantine = snap.bitmap.quarantine.clone();
            let r = f(&mut self.w, &self.reader).and_then(|v| {
                self.w.finish_op()?;
                Ok(v)
            });
            match r {
                Ok(v) => {
                    let after = self.reload().and_then(|_| self.w.maybe_commit());
                    return match after {
                        Ok(()) => Ok(v),
                        Err(e) => Err(self.poison(e)),
                    };
                }
                Err(e) => {
                    self.w.store.abort_op();
                    self.w.st = snap;
                    if is_fatal(&e) {
                        return Err(self.poison(e));
                    }
                    if matches!(e, Error::NoSpace)
                        && attempt == 0
                        && !self.w.st.bitmap.quarantine.is_empty()
                    {
                        // Freed blocks become usable after a commit.
                        if let Err(e) = self.w.commit_pending() {
                            return Err(self.poison(e));
                        }
                        let _ = self.reload();
                        continue;
                    }
                    if let Err(e2) = self.reload() {
                        return Err(self.poison(e2));
                    }
                    return Err(e);
                }
            }
        }
        unreachable!("the loop returns")
    }

    fn sync(&mut self) -> Result<()> {
        self.check_writable()?;
        if !self.w.mounted {
            return Ok(());
        }
        let r = self.w.commit_pending().and_then(|_| self.w.store.flush());
        r.map_err(|e| self.poison(e))
    }

    fn unmount(&mut self) -> Result<()> {
        if matches!(self.state, State::Unmounted) {
            return Ok(());
        }
        self.check_writable()?;
        if self.w.dirty_at_open {
            self.mount()?;
        }
        if self.w.mounted {
            let r = (|| {
                let w = &mut self.w;
                w.commit_pending()?;
                let mut attrs = w.vh_u32(VH_ATTRIBUTES)? | ATTR_UNMOUNTED;
                if matches!(w.mode, Mode::Safe) {
                    attrs &= !ATTR_INCONSISTENT;
                }
                w.set_vh_u32(VH_ATTRIBUTES, attrs)?;
                w.finish_op()?;
                w.commit_pending()?;
                w.store.flush()
            })();
            if let Err(e) = r {
                return Err(self.poison(e));
            }
        }
        self.state = State::Unmounted;
        let _ = self.reload();
        Ok(())
    }
}

fn cnid(node: NodeId) -> Result<u32> {
    let id = u32::try_from(node).map_err(|_| Error::NotFound)?;
    if id != ROOT_FOLDER_ID && id < ops::FIRST_USER_CNID {
        return Err(Error::NotFound);
    }
    Ok(id)
}

impl Filesystem for HfsPlusMut {
    fn volume_info(&self) -> VolumeInfo {
        self.read().reader.volume_info()
    }
    fn root(&self) -> NodeId {
        self.read().reader.root()
    }
    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        self.read().reader.lookup(parent, name)
    }
    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        self.read().reader.read_dir(dir)
    }
    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        self.read().reader.metadata(node)
    }
    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        Filesystem::read(&self.read().reader, node, offset, buf)
    }
    fn read_link(&self, node: NodeId) -> Result<String> {
        self.read().reader.read_link(node)
    }
    fn list_xattrs(&self, node: NodeId) -> Result<Vec<String>> {
        self.read().reader.list_xattrs(node)
    }
    fn get_xattr(&self, node: NodeId, name: &str) -> Result<Option<Vec<u8>>> {
        self.read().reader.get_xattr(node, name)
    }
}

impl FilesystemMut for HfsPlusMut {
    fn create_file(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        let parent = cnid(parent)?;
        self.write_lock().run(|w, _| w.create(parent, name, false))
    }

    fn create_dir(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        let parent = cnid(parent)?;
        self.write_lock().run(|w, _| w.create(parent, name, true))
    }

    fn write(&self, node: NodeId, offset: u64, data: &[u8]) -> Result<usize> {
        let id = cnid(node)?;
        self.write_lock().run(|w, r| w.write(r, id, offset, data))
    }

    fn set_len(&self, node: NodeId, len: u64) -> Result<()> {
        let id = cnid(node)?;
        self.write_lock().run(|w, r| w.set_len(r, id, len))
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        let parent = cnid(parent)?;
        self.write_lock().run(|w, _| w.remove(parent, name))
    }

    fn rename(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        let (parent, new_parent) = (cnid(parent)?, cnid(new_parent)?);
        self.write_lock()
            .run(|w, _| w.rename(parent, name, new_parent, new_name, replace))
    }

    fn set_attributes(&self, node: NodeId, attrs: &SetAttributes) -> Result<()> {
        let id = cnid(node)?;
        self.write_lock().run(|w, _| w.set_attributes(id, attrs))
    }

    fn sync(&self) -> Result<()> {
        self.write_lock().sync()
    }

    fn unmount(&self) -> Result<()> {
        self.write_lock().unmount()
    }
}

impl Drop for HfsPlusMut {
    /// Best effort: commit what is pending (the volume stays marked
    /// mounted; call `unmount` for a clean unmount).
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap_or_else(|e| e.into_inner());
        if matches!(inner.state, State::Writable) && inner.w.mounted {
            let _ = inner.sync();
        }
    }
}
