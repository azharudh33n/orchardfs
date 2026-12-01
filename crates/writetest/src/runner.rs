//! Runs operation sequences on a volume and on the model and compares them.
//!
//! After each operation: the answer (including the error kind), plus a
//! targeted check (the file's bytes after a write, the directory listing
//! after a create, remove or rename). Every `full_every` operations, and at
//! every unmount, the whole tree: names, kinds, sizes, SHA-256, link counts,
//! hard-link groups, hidden flags and known times. At an unmount the volume
//! is also reopened with the read-only reader (no warnings allowed) and,
//! for HFS+, checked with the fsck-style invariant checker.

use std::fmt;
use std::sync::Arc;

use orchardfs_vfs::{
    BlockDevice, DirEntry, Error, FileKind, Filesystem, FilesystemMut, NodeId, SetAttributes,
    WritableBlockDevice,
};
use serde::{Deserialize, Serialize};

use crate::crash::Cut;
use crate::device::{Mark, MemDisk, RecordingDevice};
use crate::model::{ErrKind, Expect, Model};
use crate::names;
use crate::ops::{self, COp, Limits, Op};
use crate::target::Image;
use crate::tree::{self, Compare};

/// How a run is set up.
#[derive(Debug, Clone, Copy)]
pub struct RunConfig {
    pub limits: Limits,
    /// Full tree comparison every this many changes.
    pub full_every: usize,
    /// Record device writes and model states (crash simulation).
    pub record: bool,
    /// Run the HFS+ invariant checker at every unmount.
    pub fsck: bool,
}

impl RunConfig {
    pub fn for_image(image: &Image, record: bool) -> Self {
        let growth_cap = if record { 6 << 20 } else { 16 << 20 };
        let growth = growth_cap.min(image.free_bytes / 3);
        Self {
            limits: Limits {
                max_file: if record { 2 << 20 } else { 8 << 20 },
                max_total: image.initial.total_bytes() + growth,
            },
            full_every: 16,
            record,
            fsck: true,
        }
    }
}

/// A mismatch between volume and model, with the trace that led to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Failure {
    pub image: String,
    /// Index in `trace` of the failing operation (`None`: at open).
    pub step: Option<usize>,
    pub message: String,
    pub trace: Vec<COp>,
    /// Crash cut points, for crash failures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cuts: Vec<Cut>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "image {}: {}", self.image, self.message)?;
        match self.step {
            Some(s) => writeln!(f, "at step {s} of {}:", self.trace.len())?,
            None => writeln!(f, "before the first operation")?,
        }
        for (i, op) in self.trace.iter().enumerate() {
            writeln!(
                f,
                "  {i:4}: {}",
                serde_json::to_string(op).unwrap_or_default()
            )?;
        }
        if !self.cuts.is_empty() {
            writeln!(
                f,
                "cuts: {}",
                serde_json::to_string(&self.cuts).unwrap_or_default()
            )?;
        }
        Ok(())
    }
}

/// One test run on one fresh copy of an image.
pub struct Session<'a> {
    pub image: &'a Image,
    pub cfg: RunConfig,
    pub disk: Arc<MemDisk>,
    pub dev: Arc<dyn WritableBlockDevice>,
    pub rec: Option<Arc<RecordingDevice>>,
    fs: Option<Box<dyn FilesystemMut>>,
    pub model: Model,
    pub trace: Vec<COp>,
    /// Model after each trace op (`states[0]` is the start), when recording.
    pub states: Vec<Model>,
    since_full: usize,
}

type Check = Result<(), String>;

fn check_answer<T>(e: &Expect, r: &orchardfs_vfs::Result<T>) -> Check {
    match (e, r) {
        (_, Err(err @ (Error::Corrupt(_) | Error::Io(_)))) => Err(format!("volume error: {err}")),
        (Expect::Ok, Ok(_)) => Ok(()),
        (Expect::Err(k), Err(err)) if k.contains(&ErrKind::of(err)) => Ok(()),
        (Expect::AnyErr, Err(_)) => Ok(()),
        (e, Ok(_)) => Err(format!("model expects {e:?}, volume returned Ok")),
        (e, Err(err)) => Err(format!(
            "model expects {e:?}, volume returned {:?} ({err})",
            ErrKind::of(err)
        )),
    }
}

fn first_difference(a: &[u8], b: &[u8]) -> String {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(i) => format!(
            "first difference at byte {i} (model {:#04x}, volume {:#04x})",
            a[i], b[i]
        ),
        None => format!("sizes differ: model {}, volume {}", a.len(), b.len()),
    }
}

impl<'a> Session<'a> {
    pub fn start(image: &'a Image, cfg: RunConfig) -> Result<Self, Failure> {
        let disk = image.fresh_disk();
        let vol = image.volume_of(&disk);
        let (dev, rec) = if cfg.record {
            let rec = Arc::new(RecordingDevice::new(vol));
            (rec.clone() as Arc<dyn WritableBlockDevice>, Some(rec))
        } else {
            (vol, None)
        };
        let mut s = Self {
            image,
            cfg,
            disk,
            dev,
            rec,
            fs: None,
            model: image.initial.clone(),
            trace: Vec::new(),
            states: Vec::new(),
            since_full: 0,
        };
        if cfg.record {
            s.states.push(s.model.clone());
        }
        match image.open_rw(s.dev.clone()) {
            Ok(fs) => s.fs = Some(fs),
            Err(e) => return Err(s.fail(None, format!("open for writing failed: {e}"))),
        }
        if let Err(m) = s.compare_full(s.mounted(), true) {
            return Err(s.fail(
                None,
                format!("writable mount differs from the reader before any change: {m}"),
            ));
        }
        Ok(s)
    }

    fn mounted(&self) -> &dyn Filesystem {
        self.fs.as_deref().expect("mounted")
    }

    fn fsm(&self) -> &dyn FilesystemMut {
        self.fs.as_deref().expect("mounted")
    }

    pub fn fail(&self, step: Option<usize>, message: String) -> Failure {
        Failure {
            image: self.image.name.clone(),
            step,
            message,
            trace: self.trace.clone(),
            cuts: Vec::new(),
        }
    }

    fn mark(&self, m: Mark) {
        if let Some(r) = &self.rec {
            r.mark(m);
        }
    }

    /// Resolve and run one abstract op.
    pub fn apply(&mut self, op: &Op) -> Result<(), Failure> {
        for mut cop in ops::resolve(op, &self.model) {
            if ops::fit(&mut cop, &self.model, self.cfg.limits) {
                self.exec(cop)?;
            }
        }
        Ok(())
    }

    /// Run one concrete op on both sides and compare.
    pub fn exec(&mut self, cop: COp) -> Result<(), Failure> {
        let i = self.trace.len();
        self.trace.push(cop.clone());
        let res = match &cop {
            COp::Sync => self.do_sync(i),
            COp::Remount => self.do_unmount(i, true),
            COp::Unmount => self.do_unmount(i, false),
            COp::Lookup { dir, name } => self.do_lookup(i, dir, name),
            _ => self.do_change(i, &cop),
        };
        match res {
            Ok(true) => {
                if self.cfg.record {
                    self.states.push(self.model.clone());
                }
                Ok(())
            }
            Ok(false) => {
                self.trace.pop();
                Ok(())
            }
            Err(m) => Err(self.fail(Some(i), m)),
        }
    }

    /// Final unmount and checks.
    pub fn finish(&mut self) -> Result<(), Failure> {
        self.exec(COp::Unmount)
    }

    fn vresolve(&self, path: &[String]) -> Result<NodeId, String> {
        let fs = self.mounted();
        let mut cur = fs.root();
        for (i, part) in path.iter().enumerate() {
            cur = match fs.lookup(cur, part) {
                Ok(Some(e)) => e.id,
                Ok(None) => {
                    return Err(format!(
                        "volume lookup of {:?} found nothing",
                        path[..=i].join("/")
                    ))
                }
                Err(e) => return Err(format!("volume lookup of {:?}: {e}", path[..=i].join("/"))),
            };
        }
        Ok(cur)
    }

    fn mresolve(&self, path: &[String]) -> Result<u64, String> {
        self.model
            .resolve(path)
            .ok_or_else(|| format!("model has no {:?} (bad trace?)", path.join("/")))
    }

    fn do_sync(&mut self, i: usize) -> Result<bool, String> {
        self.mark(Mark::OpStart(i));
        let r = self.fsm().sync();
        self.mark(Mark::OpEnd(i));
        r.map_err(|e| format!("sync failed: {e}"))?;
        self.mark(Mark::Durable(i));
        Ok(true)
    }

    fn do_unmount(&mut self, i: usize, again: bool) -> Result<bool, String> {
        self.mark(Mark::OpStart(i));
        let fs = self.fs.take().expect("mounted");
        fs.unmount().map_err(|e| format!("unmount failed: {e}"))?;
        match fs.create_file(fs.root(), "after-unmount") {
            Err(Error::ReadOnly(_)) => {}
            other => {
                return Err(format!(
                    "create_file after unmount must fail with ReadOnly, got {other:?}"
                ))
            }
        }
        drop(fs);
        self.mark(Mark::Durable(i));
        let ro_dev: Arc<dyn BlockDevice> = self.dev.clone();
        let (ro, warnings) = self
            .image
            .open_ro(ro_dev)
            .map_err(|e| format!("read-only open after unmount failed: {e}"))?;
        if !warnings.is_empty() {
            return Err(format!(
                "reader warnings after a clean unmount: {warnings:?}"
            ));
        }
        self.compare_full(&*ro, true)
            .map_err(|m| format!("after unmount, reader differs from model: {m}"))?;
        drop(ro);
        if self.cfg.fsck && self.image.is_hfs() {
            let problems = crate::fsck::check(&*self.dev, &crate::fsck::Expect::clean(self.image));
            if !problems.is_empty() {
                return Err(format!(
                    "fsck invariants after unmount: {}",
                    problems.join("; ")
                ));
            }
        }
        if again {
            self.fs = Some(
                self.image
                    .open_rw(self.dev.clone())
                    .map_err(|e| format!("mount again failed: {e}"))?,
            );
        }
        self.mark(Mark::OpEnd(i));
        self.since_full = 0;
        Ok(true)
    }

    fn do_lookup(&mut self, i: usize, dir: &[String], name: &str) -> Result<bool, String> {
        let mdir = self.mresolve(dir)?;
        let want = self
            .model
            .lookup(mdir, name)
            .map(|l| (l.name.clone(), self.model.nodes[&l.ino].kind()));
        let vdir = self.vresolve(dir)?;
        self.mark(Mark::OpStart(i));
        let got = self.mounted().lookup(vdir, name);
        self.mark(Mark::OpEnd(i));
        match (want, got) {
            (None, Ok(None)) => {}
            (None, Err(Error::InvalidName(_))) if !names::is_valid(name) => {}
            (Some((n, k)), Ok(Some(e))) if e.name == n && e.kind == k => {}
            (w, g) => return Err(format!("lookup {name:?}: model {w:?}, volume {g:?}")),
        }
        Ok(true)
    }

    fn do_change(&mut self, i: usize, cop: &COp) -> Result<bool, String> {
        let mut dirs_to_check: Vec<Vec<String>> = Vec::new();
        let mut file_to_check: Option<Vec<String>> = None;
        let mut node_to_check: Option<Vec<String>> = None;
        match cop {
            COp::CreateFile { dir, name } | COp::CreateDir { dir, name } => {
                let is_dir = matches!(cop, COp::CreateDir { .. });
                let mdir = self.mresolve(dir)?;
                let (e, _) = self.model.create(mdir, name, is_dir);
                if e == Expect::Skip {
                    return Ok(false);
                }
                let vdir = self.vresolve(dir)?;
                self.mark(Mark::OpStart(i));
                let r = if is_dir {
                    self.fsm().create_dir(vdir, name)
                } else {
                    self.fsm().create_file(vdir, name)
                };
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                if let Ok(entry) = r {
                    self.check_created(vdir, name, is_dir, &entry)?;
                    dirs_to_check.push(dir.clone());
                }
            }
            COp::Write {
                path,
                offset,
                len,
                seed,
            } => {
                let ino = self.mresolve(path)?;
                let data = ops::data(*seed, *len);
                let e = self.model.write(ino, *offset, &data);
                if e == Expect::Skip {
                    return Ok(false);
                }
                let vid = self.vresolve(path)?;
                self.mark(Mark::OpStart(i));
                let r = self.fsm().write(vid, *offset, &data);
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                if let Ok(n) = r {
                    if n != data.len() {
                        return Err(format!("write returned {n}, wrote {} bytes", data.len()));
                    }
                    file_to_check = Some(path.clone());
                }
            }
            COp::SetLen { path, len } => {
                let ino = self.mresolve(path)?;
                let e = self.model.set_len(ino, *len);
                if e == Expect::Skip {
                    return Ok(false);
                }
                let vid = self.vresolve(path)?;
                self.mark(Mark::OpStart(i));
                let r = self.fsm().set_len(vid, *len);
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                if r.is_ok() {
                    file_to_check = Some(path.clone());
                }
            }
            COp::Remove { dir, name } => {
                let mdir = self.mresolve(dir)?;
                let e = self.model.remove(mdir, name);
                if e == Expect::Skip {
                    return Ok(false);
                }
                let vdir = self.vresolve(dir)?;
                self.mark(Mark::OpStart(i));
                let r = self.fsm().remove(vdir, name);
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                dirs_to_check.push(dir.clone());
            }
            COp::Rename {
                dir,
                name,
                to_dir,
                to_name,
                replace,
            } => {
                let mdir = self.mresolve(dir)?;
                let mto = self.mresolve(to_dir)?;
                let e = self.model.rename(mdir, name, mto, to_name, *replace);
                if e == Expect::Skip {
                    return Ok(false);
                }
                let vdir = self.vresolve(dir)?;
                let vto = self.vresolve(to_dir)?;
                self.mark(Mark::OpStart(i));
                let r = self.fsm().rename(vdir, name, vto, to_name, *replace);
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                dirs_to_check.push(dir.clone());
                if to_dir != dir {
                    dirs_to_check.push(to_dir.clone());
                }
            }
            COp::SetAttrs {
                path,
                created,
                modified,
                accessed,
                hidden,
            } => {
                let ino = self.mresolve(path)?;
                let attrs = SetAttributes {
                    created: created.map(ops::unix_time),
                    modified: modified.map(ops::unix_time),
                    accessed: accessed.map(ops::unix_time),
                    hidden: *hidden,
                };
                let e = self.model.set_attrs(ino, &attrs);
                let vid = self.vresolve(path)?;
                self.mark(Mark::OpStart(i));
                let r = self.fsm().set_attributes(vid, &attrs);
                self.mark(Mark::OpEnd(i));
                check_answer(&e, &r)?;
                node_to_check = Some(path.clone());
            }
            COp::Sync | COp::Remount | COp::Unmount | COp::Lookup { .. } => unreachable!(),
        }
        for d in dirs_to_check {
            self.check_dir(&d)?;
        }
        if let Some(p) = file_to_check {
            self.check_file(&p)?;
        }
        if let Some(p) = node_to_check {
            self.check_node(&p)?;
        }
        self.since_full += 1;
        if self.since_full >= self.cfg.full_every {
            self.since_full = 0;
            self.compare_full(self.mounted(), true)?;
        }
        Ok(true)
    }

    fn check_created(&self, vdir: NodeId, name: &str, is_dir: bool, entry: &DirEntry) -> Check {
        let want_kind = if is_dir {
            FileKind::Directory
        } else {
            FileKind::File
        };
        let stored = names::stored(name);
        if entry.name != stored || entry.kind != want_kind {
            return Err(format!(
                "create {name:?} returned {:?} {:?}, expected {stored:?} {want_kind:?}",
                entry.name, entry.kind
            ));
        }
        match self.mounted().lookup(vdir, name) {
            Ok(Some(e)) if e.id == entry.id => Ok(()),
            other => Err(format!("lookup right after create {name:?}: {other:?}")),
        }
    }

    fn check_dir(&self, path: &[String]) -> Check {
        let Some(mdir) = self.model.resolve(path) else {
            return Ok(());
        };
        if !self.model.nodes[&mdir].is_dir() {
            return Ok(());
        }
        let want: Vec<(String, FileKind)> = self
            .model
            .list(mdir)
            .into_iter()
            .map(|l| (l.name, self.model.nodes[&l.ino].kind()))
            .collect();
        let vdir = self.vresolve(path)?;
        let got: Vec<(String, FileKind)> = tree::list_dir(self.mounted(), self.model.rules, vdir)?
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect();
        if want != got {
            let missing: Vec<_> = want.iter().filter(|w| !got.contains(w)).take(5).collect();
            let extra: Vec<_> = got.iter().filter(|g| !want.contains(g)).take(5).collect();
            return Err(format!(
                "listing of {:?} differs: missing {missing:?}, extra {extra:?} (model {} entries, volume {})",
                path.join("/"),
                want.len(),
                got.len()
            ));
        }
        Ok(())
    }

    fn check_file(&self, path: &[String]) -> Check {
        let ino = self.mresolve(path)?;
        let want = self.model.content(ino).expect("file").clone();
        let vid = self.vresolve(path)?;
        let meta = self
            .mounted()
            .metadata(vid)
            .map_err(|e| format!("metadata of {:?}: {e}", path.join("/")))?;
        if meta.size != want.len() as u64 {
            return Err(format!(
                "{:?}: size {} on volume, model {}",
                path.join("/"),
                meta.size,
                want.len()
            ));
        }
        let got = tree::read_all(self.mounted(), vid, meta.size)?;
        if got != *want {
            return Err(format!(
                "{:?}: content differs, {}",
                path.join("/"),
                first_difference(&want, &got)
            ));
        }
        Ok(())
    }

    fn check_node(&self, path: &[String]) -> Check {
        let ino = self.mresolve(path)?;
        let vid = self.vresolve(path)?;
        let m = self
            .mounted()
            .metadata(vid)
            .map_err(|e| format!("metadata of {:?}: {e}", path.join("/")))?;
        let n = &self.model.nodes[&ino];
        let t = n.times;
        for (what, a, b) in [
            ("created", t.created, m.created),
            ("modified", t.modified, m.modified),
            ("accessed", t.accessed, m.accessed),
        ] {
            if a.is_some() && a != b {
                return Err(format!("{:?}: {what} {a:?}, volume {b:?}", path.join("/")));
            }
        }
        if let Some(h) = self.model.expected_hidden(path.last().unwrap(), ino) {
            if h != m.hidden {
                return Err(format!(
                    "{:?}: hidden {h}, volume {}",
                    path.join("/"),
                    m.hidden
                ));
            }
        }
        Ok(())
    }

    fn compare_full(&self, fs: &dyn Filesystem, content: bool) -> Check {
        let got = tree::volume_tree(fs, self.model.rules, content)?;
        let want = self.model.tree(content);
        let how = Compare {
            content,
            attributes: true,
            link_groups: true,
        };
        let d = tree::diff(&want, &got, how, 12);
        if d.is_empty() {
            Ok(())
        } else {
            Err(format!("tree differs: {}", d.join("; ")))
        }
    }
}

/// Run a whole abstract sequence, then unmount and check.
pub fn run_sequence<'a>(
    image: &'a Image,
    ops: &[Op],
    cfg: RunConfig,
) -> Result<Session<'a>, Failure> {
    let mut s = Session::start(image, cfg)?;
    for op in ops {
        s.apply(op)?;
    }
    s.finish()?;
    Ok(s)
}

/// Replay a concrete trace (a repro). A trailing `Unmount` is the finish.
pub fn run_trace<'a>(
    image: &'a Image,
    trace: &[COp],
    cfg: RunConfig,
) -> Result<Session<'a>, Failure> {
    let mut s = Session::start(image, cfg)?;
    let body = match trace.last() {
        Some(COp::Unmount) => &trace[..trace.len() - 1],
        _ => trace,
    };
    for op in body {
        s.exec(op.clone())?;
    }
    s.finish()?;
    Ok(s)
}
