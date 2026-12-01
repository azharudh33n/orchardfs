//! Reference filesystem: the model behind the vfs traits, persisted to a
//! block device with an atomic two-slot commit.
//!
//! It lets the harness test itself before (and independently of) the HFS+
//! writer: the runner, the tree comparison, the crash simulator and export
//! all run against it. [`Bug`] injects known defects; the self-tests check
//! that the harness catches each one.
//!
//! Layout: superblock in sector 0 (one 512-byte write, so atomic under the
//! crash model), then two payload slots. Commit: write the payload to the
//! unused slot, flush, write the superblock pointing to it, flush.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{
    BlockDevice, DirEntry, Error, FileKind, Filesystem, FilesystemMut, FsType, Metadata, NodeId,
    Result, SetAttributes, VolumeInfo, WritableBlockDevice,
};

use crate::model::{Body, Expect, Ino, Link, Model, Node, Times, ROOT};
use crate::names::{self, NameRules};
use crate::tree::sha256;

const MAGIC: &[u8; 8] = b"ORCHREF1";
const SB_SIZE: usize = 512;
const SLOT_START: u64 = 4096;

/// Defects the reference filesystem can be built with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bug {
    /// Uses binary name compare on a case-insensitive volume.
    IgnoreCase,
    /// `read_dir` returns entries in reverse order.
    UnsortedReadDir,
    /// Writes longer than 64 KiB lose their last byte.
    TruncateLargeWrites,
    /// `remove` of a non-empty directory deletes it with its contents.
    RemoveNonEmptyDir,
    /// Commit does not flush the payload before the superblock.
    NoFlushBeforeCommit,
    /// Commit persists the state from before the last change.
    StaleSync,
    /// `set_attributes` ignores the hidden flag.
    LoseHiddenFlag,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RefOptions {
    pub bug: Option<Bug>,
    /// Commit after every change (so crash states fall between syncs too).
    pub commit_each_op: bool,
}

struct State {
    model: Model,
    /// State before the last change ([`Bug::StaleSync`]).
    prev: Model,
    gen: u64,
    slot: u8,
    unmounted: bool,
    /// Name of each inode, for `metadata().hidden` (rebuilt on demand).
    names: Option<HashMap<Ino, String>>,
}

pub struct RefFs {
    dev: Arc<dyn WritableBlockDevice>,
    opts: RefOptions,
    writable: bool,
    clean_at_open: bool,
    st: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn slot_size(dev_size: u64) -> u64 {
    (dev_size.saturating_sub(SLOT_START) / 2) & !511
}

/// Size a reference device needs for `model` plus `growth` bytes of data.
pub fn device_size(model: &Model, growth: u64) -> u64 {
    let slot = (encode(model).len() as u64 + growth * 2 + (1 << 20) + 511) & !511;
    SLOT_START + 2 * slot
}

/// Adapter so a read-only device can back a read-only [`RefFs`].
struct NoWrite(Arc<dyn BlockDevice>);

impl BlockDevice for NoWrite {
    fn size(&self) -> u64 {
        self.0.size()
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_exact_at(offset, buf)
    }
}

impl WritableBlockDevice for NoWrite {
    fn write_all_at(&self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

struct Superblock {
    gen: u64,
    slot: u8,
    clean: bool,
    len: u64,
    sha: [u8; 32],
}

impl Superblock {
    fn encode(&self) -> [u8; SB_SIZE] {
        let mut b = [0u8; SB_SIZE];
        b[..8].copy_from_slice(MAGIC);
        b[8..16].copy_from_slice(&self.gen.to_le_bytes());
        b[16] = self.slot;
        b[17] = u8::from(self.clean);
        b[24..32].copy_from_slice(&self.len.to_le_bytes());
        b[32..64].copy_from_slice(&self.sha);
        b
    }

    fn decode(b: &[u8; SB_SIZE]) -> Result<Self> {
        if &b[..8] != MAGIC {
            return Err(Error::Corrupt("reference superblock magic".into()));
        }
        Ok(Self {
            gen: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            slot: b[16],
            clean: b[17] != 0,
            len: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            sha: b[32..64].try_into().unwrap(),
        })
    }
}

impl RefFs {
    /// Write `model` as a cleanly unmounted volume.
    pub fn format(dev: &dyn WritableBlockDevice, model: &Model) -> Result<()> {
        let payload = encode(model);
        if payload.len() as u64 > slot_size(dev.size()) {
            return Err(Error::NoSpace);
        }
        dev.write_all_at(SLOT_START, &payload)?;
        let sb = Superblock {
            gen: 1,
            slot: 0,
            clean: true,
            len: payload.len() as u64,
            sha: sha256(&payload),
        };
        dev.write_all_at(0, &sb.encode())?;
        dev.flush()?;
        Ok(())
    }

    pub fn open(dev: Arc<dyn WritableBlockDevice>, opts: RefOptions) -> Result<Self> {
        Self::open_inner(dev, opts, true)
    }

    pub fn open_read_only(dev: Arc<dyn BlockDevice>, opts: RefOptions) -> Result<Self> {
        Self::open_inner(Arc::new(NoWrite(dev)), opts, false)
    }

    fn open_inner(
        dev: Arc<dyn WritableBlockDevice>,
        opts: RefOptions,
        writable: bool,
    ) -> Result<Self> {
        let mut raw = [0u8; SB_SIZE];
        dev.read_exact_at(0, &mut raw)?;
        let sb = Superblock::decode(&raw)?;
        let ss = slot_size(dev.size());
        if sb.slot > 1 || sb.len > ss {
            return Err(Error::Corrupt("reference superblock fields".into()));
        }
        let mut payload = vec![0u8; sb.len as usize];
        dev.read_exact_at(SLOT_START + u64::from(sb.slot) * ss, &mut payload)?;
        if sha256(&payload) != sb.sha {
            return Err(Error::Corrupt("reference payload checksum".into()));
        }
        let mut model =
            decode(&payload).ok_or_else(|| Error::Corrupt("reference payload".into()))?;
        if opts.bug == Some(Bug::IgnoreCase) {
            model = rekey(&model, NameRules::CaseSensitive);
        }
        let fs = Self {
            dev,
            opts,
            writable,
            clean_at_open: sb.clean,
            st: Mutex::new(State {
                prev: model.clone(),
                model,
                gen: sb.gen,
                slot: sb.slot,
                unmounted: false,
                names: None,
            }),
        };
        if writable {
            // Mark the volume in use (dirty) on disk.
            let mut st = lock(&fs.st);
            fs.commit(&mut st, false)?;
        }
        Ok(fs)
    }

    /// Warnings a reader reports (like `HfsPlus::warnings`).
    pub fn warnings(&self) -> Vec<String> {
        if self.clean_at_open {
            Vec::new()
        } else {
            vec!["volume was not cleanly unmounted".into()]
        }
    }

    fn commit(&self, st: &mut State, clean: bool) -> Result<()> {
        let which = if self.opts.bug == Some(Bug::StaleSync) {
            &st.prev
        } else {
            &st.model
        };
        let mut payload_model = which.clone();
        if self.opts.bug == Some(Bug::IgnoreCase) {
            payload_model.rules = NameRules::CaseInsensitive;
        }
        let payload = encode(&payload_model);
        let ss = slot_size(self.dev.size());
        if payload.len() as u64 > ss {
            return Err(Error::NoSpace);
        }
        let slot = 1 - st.slot;
        let base = SLOT_START + u64::from(slot) * ss;
        for (i, chunk) in payload.chunks(64 << 10).enumerate() {
            self.dev
                .write_all_at(base + (i as u64) * (64 << 10), chunk)?;
        }
        if self.opts.bug != Some(Bug::NoFlushBeforeCommit) {
            self.dev.flush()?;
        }
        let sb = Superblock {
            gen: st.gen + 1,
            slot,
            clean,
            len: payload.len() as u64,
            sha: sha256(&payload),
        };
        self.dev.write_all_at(0, &sb.encode())?;
        self.dev.flush()?;
        st.gen += 1;
        st.slot = slot;
        Ok(())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.st)
    }

    fn writable_state(&self) -> Result<MutexGuard<'_, State>> {
        let st = self.state();
        if !self.writable || st.unmounted {
            return Err(Error::ReadOnly("reference volume not writable".into()));
        }
        Ok(st)
    }

    /// Run a model change with the volume's answer mapping.
    fn change(&self, f: impl FnOnce(&mut Model) -> Expect) -> Result<()> {
        let mut st = self.writable_state()?;
        let before = st.model.clone();
        match f(&mut st.model) {
            Expect::Ok => {
                st.prev = before;
                st.names = None;
                if self.opts.commit_each_op {
                    self.commit(&mut st, false)?;
                }
                Ok(())
            }
            Expect::Err(kinds) => Err(kinds[0].to_error()),
            Expect::AnyErr => Err(Error::InvalidName("move into itself".into())),
            Expect::Skip => Err(Error::Unsupported("left open by the contract".into())),
        }
    }

    fn node_of(m: &Model, id: NodeId) -> Result<&Node> {
        m.node(id).ok_or(Error::NotFound)
    }
}

/// The same tree under other name rules.
fn rekey(m: &Model, rules: NameRules) -> Model {
    let mut out = m.clone();
    out.rules = rules;
    for n in out.nodes.values_mut() {
        if let Body::Dir { entries, .. } = &mut n.body {
            *entries = entries
                .values()
                .map(|l| (rules.key(&l.name), l.clone()))
                .collect();
        }
    }
    out
}

impl Filesystem for RefFs {
    fn volume_info(&self) -> VolumeInfo {
        let st = self.state();
        let ss = slot_size(self.dev.size());
        let cs = self.opts.bug != Some(Bug::IgnoreCase) && st.model.rules.case_sensitive();
        VolumeInfo {
            fs_type: if cs { FsType::Hfsx } else { FsType::HfsPlus },
            label: "REFERENCE".into(),
            uuid: None,
            total_bytes: ss,
            free_bytes: ss.saturating_sub(st.model.total_bytes()),
            block_size: 4096,
            case_sensitive: cs,
        }
    }

    fn root(&self) -> NodeId {
        ROOT
    }

    fn lookup(&self, parent: NodeId, name: &str) -> Result<Option<DirEntry>> {
        let st = self.state();
        let p = Self::node_of(&st.model, parent)?;
        if !p.is_dir() {
            return Err(Error::NotADirectory);
        }
        Ok(st.model.lookup(parent, name).map(|l| DirEntry {
            name: l.name.clone(),
            id: l.ino,
            kind: st.model.nodes[&l.ino].kind(),
        }))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Vec<DirEntry>> {
        let st = self.state();
        if !Self::node_of(&st.model, dir)?.is_dir() {
            return Err(Error::NotADirectory);
        }
        let mut out: Vec<DirEntry> = st
            .model
            .list(dir)
            .into_iter()
            .map(|l| DirEntry {
                kind: st.model.nodes[&l.ino].kind(),
                name: l.name,
                id: l.ino,
            })
            .collect();
        if self.opts.bug == Some(Bug::UnsortedReadDir) {
            out.reverse();
        }
        Ok(out)
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let mut st = self.state();
        if st.names.is_none() {
            let mut names = HashMap::new();
            for n in st.model.nodes.values() {
                if let Body::Dir { entries, .. } = &n.body {
                    for l in entries.values() {
                        names.insert(l.ino, l.name.clone());
                    }
                }
            }
            st.names = Some(names);
        }
        let n = Self::node_of(&st.model, node)?;
        let name = st
            .names
            .as_ref()
            .unwrap()
            .get(&node)
            .cloned()
            .unwrap_or_default();
        let size = match &n.body {
            Body::File(d) => d.len() as u64,
            Body::Symlink(t) => t.len() as u64,
            _ => 0,
        };
        Ok(Metadata {
            id: node,
            kind: n.kind(),
            size,
            allocated_size: size.next_multiple_of(4096),
            created: n.times.created,
            modified: n.times.modified,
            accessed: n.times.accessed,
            changed: None,
            mode: if n.is_dir() { 0o755 } else { 0o644 },
            uid: 0,
            gid: 0,
            link_count: if n.is_dir() { 2 } else { n.nlink },
            hidden: node != ROOT && (n.hidden_flag == Some(true) || name.starts_with('.')),
        })
    }

    fn read(&self, node: NodeId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let st = self.state();
        let n = Self::node_of(&st.model, node)?;
        let data: &[u8] = match &n.body {
            Body::File(d) => d,
            Body::Symlink(t) => t.as_bytes(),
            Body::Dir { .. } => return Err(Error::IsADirectory),
            Body::Other => return Err(Error::Unsupported("special file".into())),
        };
        let start = (offset as usize).min(data.len());
        let len = buf.len().min(data.len() - start);
        buf[..len].copy_from_slice(&data[start..start + len]);
        Ok(len)
    }

    fn read_link(&self, node: NodeId) -> Result<String> {
        let st = self.state();
        match &Self::node_of(&st.model, node)?.body {
            Body::Symlink(t) => Ok(t.clone()),
            _ => Err(Error::Unsupported("not a symbolic link".into())),
        }
    }

    fn list_xattrs(&self, _: NodeId) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn get_xattr(&self, _: NodeId, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

impl FilesystemMut for RefFs {
    fn create_file(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        let mut made = None;
        self.change(|m| {
            let (e, ino) = m.create(parent, name, false);
            made = ino;
            e
        })?;
        Ok(DirEntry {
            name: names::stored(name),
            id: made.unwrap(),
            kind: FileKind::File,
        })
    }

    fn create_dir(&self, parent: NodeId, name: &str) -> Result<DirEntry> {
        let mut made = None;
        self.change(|m| {
            let (e, ino) = m.create(parent, name, true);
            made = ino;
            e
        })?;
        Ok(DirEntry {
            name: names::stored(name),
            id: made.unwrap(),
            kind: FileKind::Directory,
        })
    }

    fn write(&self, node: NodeId, offset: u64, data: &[u8]) -> Result<usize> {
        let keep = if self.opts.bug == Some(Bug::TruncateLargeWrites) && data.len() > 64 << 10 {
            &data[..data.len() - 1]
        } else {
            data
        };
        self.change(|m| m.write(node, offset, keep))?;
        Ok(data.len())
    }

    fn set_len(&self, node: NodeId, len: u64) -> Result<()> {
        self.change(|m| m.set_len(node, len))
    }

    fn remove(&self, parent: NodeId, name: &str) -> Result<()> {
        let bug = self.opts.bug == Some(Bug::RemoveNonEmptyDir);
        self.change(|m| match m.remove(parent, name) {
            Expect::Err(k) if bug && k == [crate::model::ErrKind::NotEmpty] => {
                remove_tree(m, parent, name);
                Expect::Ok
            }
            e => e,
        })
    }

    fn rename(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
        replace: bool,
    ) -> Result<()> {
        self.change(|m| m.rename(parent, name, new_parent, new_name, replace))
    }

    fn set_attributes(&self, node: NodeId, attrs: &SetAttributes) -> Result<()> {
        let mut a = attrs.clone();
        if self.opts.bug == Some(Bug::LoseHiddenFlag) {
            a.hidden = None;
        }
        self.change(|m| m.set_attrs(node, &a))
    }

    fn sync(&self) -> Result<()> {
        let mut st = self.writable_state()?;
        self.commit(&mut st, false)
    }

    fn unmount(&self) -> Result<()> {
        let mut st = self.writable_state()?;
        self.commit(&mut st, true)?;
        st.unmounted = true;
        Ok(())
    }
}

fn remove_tree(m: &mut Model, dir: Ino, name: &str) {
    let ino = m.lookup(dir, name).expect("exists").ino;
    for child in m.list(ino) {
        remove_tree(m, ino, &child.name);
    }
    let _ = m.remove(dir, name);
}

// ----- payload encoding -----------------------------------------------------

struct Enc(Vec<u8>);

impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn time(&mut self, t: Option<SystemTime>) {
        match t {
            None => self.u8(0),
            Some(t) => {
                let (neg, d) = match t.duration_since(UNIX_EPOCH) {
                    Ok(d) => (0, d),
                    Err(e) => (1, e.duration()),
                };
                self.u8(1 + neg);
                self.u64(d.as_secs());
                self.u32(d.subsec_nanos());
            }
        }
    }
}

struct Dec<'a>(&'a [u8]);

impl Dec<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = usize::try_from(self.u64()?).ok()?;
        Some(self.take(n)?.to_vec())
    }
    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?).ok()
    }
    fn time(&mut self) -> Option<Option<SystemTime>> {
        match self.u8()? {
            0 => Some(None),
            tag @ (1 | 2) => {
                let d = Duration::new(self.u64()?, self.u32()?);
                Some(Some(if tag == 1 {
                    UNIX_EPOCH + d
                } else {
                    UNIX_EPOCH - d
                }))
            }
            _ => None,
        }
    }
}

pub(crate) fn encode(m: &Model) -> Vec<u8> {
    let mut e = Enc(Vec::new());
    e.u8(u8::from(m.rules.case_sensitive()));
    e.u64(m.next);
    e.u64(m.nodes.len() as u64);
    for (&ino, n) in &m.nodes {
        e.u64(ino);
        e.u32(n.nlink);
        e.u8(match n.hidden_flag {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });
        e.time(n.times.created);
        e.time(n.times.modified);
        e.time(n.times.accessed);
        e.u8(u8::from(n.multi_link) | u8::from(n.fresh) << 1);
        match &n.body {
            Body::Dir { parent, entries } => {
                e.u8(0);
                e.u64(*parent);
                e.u64(entries.len() as u64);
                for l in entries.values() {
                    e.bytes(l.name.as_bytes());
                    e.u64(l.ino);
                }
            }
            Body::File(d) => {
                e.u8(1);
                e.bytes(d);
            }
            Body::Symlink(t) => {
                e.u8(2);
                e.bytes(t.as_bytes());
            }
            Body::Other => e.u8(3),
        }
    }
    e.0
}

pub(crate) fn decode(b: &[u8]) -> Option<Model> {
    let mut d = Dec(b);
    let rules = NameRules::from_case_sensitive(d.u8()? != 0);
    let mut m = Model::new(rules);
    m.next = d.u64()?;
    m.nodes.clear();
    for _ in 0..d.u64()? {
        let ino = d.u64()?;
        let nlink = d.u32()?;
        let hidden_flag = match d.u8()? {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        };
        let times = Times {
            created: d.time()?,
            modified: d.time()?,
            accessed: d.time()?,
        };
        let flags = d.u8()?;
        let body = match d.u8()? {
            0 => {
                let parent = d.u64()?;
                let mut entries = std::collections::BTreeMap::new();
                for _ in 0..d.u64()? {
                    let name = d.string()?;
                    let ino = d.u64()?;
                    entries.insert(rules.key(&name), Link { name, ino });
                }
                Body::Dir { parent, entries }
            }
            1 => Body::File(Arc::new(d.bytes()?)),
            2 => Body::Symlink(d.string()?),
            _ => Body::Other,
        };
        m.nodes.insert(
            ino,
            Node {
                body,
                nlink,
                hidden_flag,
                times,
                multi_link: flags & 1 != 0,
                fresh: flags & 2 != 0,
            },
        );
    }
    d.0.is_empty().then_some(m)
}
