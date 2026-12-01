//! The model: an in-memory tree with the semantics of [`FilesystemMut`].
//!
//! Nodes are inodes; directories map name keys ([`NameRules::key`]) to links,
//! so hard links are two links to one inode. Every mutating method returns
//! what the volume must answer ([`Expect`]) and changes the model only when
//! the answer is `Ok`.
//!
//! Where the `FilesystemMut` contract leaves a case open (for example
//! renaming one hard link onto another link of the same file), the model
//! answers [`Expect::Skip`] and the runner does not send that operation.
//!
//! Times are tracked only while they are known: an explicit
//! `set_attributes` makes a time known; a change the volume stamps with "now"
//! (writing a file, adding to a directory) makes it unknown again.
//!
//! [`FilesystemMut`]: orchardfs_vfs::FilesystemMut

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use orchardfs_vfs::{Error, FileKind, SetAttributes};
use serde::{Deserialize, Serialize};

use crate::names::{self, NameRules};

pub type Ino = u64;
pub const ROOT: Ino = 1;

/// Error kinds compared between model and volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrKind {
    NotFound,
    NotADirectory,
    IsADirectory,
    AlreadyExists,
    NotEmpty,
    NoSpace,
    ReadOnly,
    InvalidName,
    Unsupported,
    Corrupt,
    Io,
}

impl ErrKind {
    pub fn of(e: &Error) -> Self {
        match e {
            Error::Io(_) => Self::Io,
            Error::NotFound => Self::NotFound,
            Error::NotADirectory => Self::NotADirectory,
            Error::IsADirectory => Self::IsADirectory,
            Error::Corrupt(_) => Self::Corrupt,
            Error::Unsupported(_) => Self::Unsupported,
            Error::AlreadyExists => Self::AlreadyExists,
            Error::NotEmpty => Self::NotEmpty,
            Error::NoSpace => Self::NoSpace,
            Error::ReadOnly(_) => Self::ReadOnly,
            Error::InvalidName(_) => Self::InvalidName,
        }
    }

    pub fn to_error(self) -> Error {
        match self {
            Self::NotFound => Error::NotFound,
            Self::NotADirectory => Error::NotADirectory,
            Self::IsADirectory => Error::IsADirectory,
            Self::AlreadyExists => Error::AlreadyExists,
            Self::NotEmpty => Error::NotEmpty,
            Self::NoSpace => Error::NoSpace,
            Self::ReadOnly => Error::ReadOnly("reference".into()),
            Self::InvalidName => Error::InvalidName("reference".into()),
            Self::Unsupported => Error::Unsupported("reference".into()),
            Self::Corrupt => Error::Corrupt("reference".into()),
            Self::Io => Error::Io(std::io::ErrorKind::Other.into()),
        }
    }
}

/// What the volume must answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    Ok,
    /// One of these errors (the contract does not fix the precedence).
    Err(Vec<ErrKind>),
    /// Some error other than `Corrupt` or `Io`; the model is unchanged.
    AnyErr,
    /// Behavior left open by the contract: do not send the operation.
    Skip,
}

#[derive(Debug, Clone)]
pub struct Link {
    /// Name as stored (decomposed).
    pub name: String,
    pub ino: Ino,
}

#[derive(Debug, Clone)]
pub enum Body {
    Dir {
        parent: Ino,
        entries: BTreeMap<Vec<u16>, Link>,
    },
    File(Arc<Vec<u8>>),
    Symlink(String),
    Other,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Times {
    pub created: Option<SystemTime>,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub body: Body,
    pub nlink: u32,
    /// Finder "invisible" flag, when known.
    pub hidden_flag: Option<bool>,
    pub times: Times,
    /// Had more than one link at some point (hidden flag and name are then
    /// ambiguous, so they are not compared).
    pub multi_link: bool,
    /// Created by the test sequence (preferred target of operations).
    pub fresh: bool,
}

impl Node {
    pub fn kind(&self) -> FileKind {
        match self.body {
            Body::Dir { .. } => FileKind::Directory,
            Body::File(_) => FileKind::File,
            Body::Symlink(_) => FileKind::Symlink,
            Body::Other => FileKind::Other,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self.body, Body::Dir { .. })
    }
}

#[derive(Debug, Clone)]
pub struct Model {
    pub rules: NameRules,
    pub nodes: BTreeMap<Ino, Node>,
    pub next: Ino,
}

impl Model {
    pub fn new(rules: NameRules) -> Self {
        let root = Node {
            body: Body::Dir {
                parent: ROOT,
                entries: BTreeMap::new(),
            },
            nlink: 1,
            hidden_flag: Some(false),
            times: Times::default(),
            multi_link: false,
            fresh: false,
        };
        Self {
            rules,
            nodes: BTreeMap::from([(ROOT, root)]),
            next: ROOT + 1,
        }
    }

    pub fn node(&self, ino: Ino) -> Option<&Node> {
        self.nodes.get(&ino)
    }

    fn entries(&self, dir: Ino) -> Option<&BTreeMap<Vec<u16>, Link>> {
        match &self.nodes.get(&dir)?.body {
            Body::Dir { entries, .. } => Some(entries),
            _ => None,
        }
    }

    fn entries_mut(&mut self, dir: Ino) -> &mut BTreeMap<Vec<u16>, Link> {
        match &mut self.nodes.get_mut(&dir).expect("directory exists").body {
            Body::Dir { entries, .. } => entries,
            _ => panic!("not a directory"),
        }
    }

    /// Links of a directory in volume order.
    pub fn list(&self, dir: Ino) -> Vec<Link> {
        self.entries(dir)
            .map(|e| e.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn lookup(&self, dir: Ino, name: &str) -> Option<&Link> {
        self.entries(dir)?.get(&self.rules.key(name))
    }

    pub fn resolve(&self, path: &[String]) -> Option<Ino> {
        let mut cur = ROOT;
        for part in path {
            cur = self.lookup(cur, part)?.ino;
        }
        Some(cur)
    }

    pub fn content(&self, ino: Ino) -> Option<&Arc<Vec<u8>>> {
        match &self.nodes.get(&ino)?.body {
            Body::File(d) => Some(d),
            _ => None,
        }
    }

    /// Bytes of file data, each inode counted once.
    pub fn total_bytes(&self) -> u64 {
        self.nodes
            .values()
            .map(|n| match &n.body {
                Body::File(d) => d.len() as u64,
                _ => 0,
            })
            .sum()
    }

    /// Every entry below the root with its path, depth first, volume order.
    pub fn walk(&self) -> Vec<(Vec<String>, Ino)> {
        let mut out = Vec::new();
        let mut stack = vec![(Vec::new(), ROOT)];
        while let Some((path, dir)) = stack.pop() {
            let mut subdirs = Vec::new();
            for link in self.list(dir) {
                let mut p = path.clone();
                p.push(link.name.clone());
                if self.nodes[&link.ino].is_dir() {
                    subdirs.push((p.clone(), link.ino));
                }
                out.push((p, link.ino));
            }
            stack.extend(subdirs.into_iter().rev());
        }
        out
    }

    /// True when `a` is `d` or one of its ancestors (directories only).
    pub fn is_ancestor(&self, a: Ino, mut d: Ino) -> bool {
        loop {
            if a == d {
                return true;
            }
            match self.nodes.get(&d).map(|n| &n.body) {
                Some(Body::Dir { parent, .. }) if *parent != d => d = *parent,
                _ => return false,
            }
        }
    }

    /// `metadata().hidden` the volume must report for `ino` reached as `name`.
    pub fn expected_hidden(&self, name: &str, ino: Ino) -> Option<bool> {
        let n = &self.nodes[&ino];
        if n.multi_link {
            return None;
        }
        if name.starts_with('.') {
            return Some(true);
        }
        n.hidden_flag
    }

    fn touch(&mut self, ino: Ino) {
        if let Some(n) = self.nodes.get_mut(&ino) {
            n.times.modified = None;
            n.times.accessed = None;
        }
    }

    // ----- building (loading an existing volume) --------------------------

    /// Add an entry while loading a volume. Returns its inode.
    pub fn insert(&mut self, dir: Ino, name: &str, body: Body, times: Times) -> Ino {
        let ino = self.next;
        self.next += 1;
        let body = match body {
            Body::Dir { entries, .. } => Body::Dir {
                parent: dir,
                entries,
            },
            b => b,
        };
        self.nodes.insert(
            ino,
            Node {
                body,
                nlink: 1,
                hidden_flag: Some(false),
                times,
                multi_link: false,
                fresh: false,
            },
        );
        let key = self.rules.key(name);
        let old = self.entries_mut(dir).insert(
            key,
            Link {
                name: name.to_string(),
                ino,
            },
        );
        assert!(old.is_none(), "duplicate name {name:?} while loading");
        ino
    }

    /// Add one more link to an existing file while loading.
    pub fn insert_link(&mut self, dir: Ino, name: &str, ino: Ino) {
        let key = self.rules.key(name);
        self.entries_mut(dir).insert(
            key,
            Link {
                name: name.to_string(),
                ino,
            },
        );
        let n = self.nodes.get_mut(&ino).expect("link target");
        n.nlink += 1;
        n.multi_link = true;
    }

    // ----- operations -----------------------------------------------------

    pub fn create(&mut self, dir: Ino, name: &str, is_dir: bool) -> (Expect, Option<Ino>) {
        if self.entries(dir).is_none() {
            return (Expect::Err(vec![ErrKind::NotADirectory]), None);
        }
        if !names::is_valid(name) {
            return (Expect::Err(vec![ErrKind::InvalidName]), None);
        }
        if self.lookup(dir, name).is_some() {
            return (Expect::Err(vec![ErrKind::AlreadyExists]), None);
        }
        let body = if is_dir {
            Body::Dir {
                parent: dir,
                entries: BTreeMap::new(),
            }
        } else {
            Body::File(Arc::new(Vec::new()))
        };
        let ino = self.insert(dir, &names::stored(name), body, Times::default());
        self.nodes.get_mut(&ino).unwrap().fresh = true;
        self.touch(dir);
        (Expect::Ok, Some(ino))
    }

    pub fn write(&mut self, ino: Ino, offset: u64, data: &[u8]) -> Expect {
        let Some(node) = self.nodes.get_mut(&ino) else {
            return Expect::Err(vec![ErrKind::NotFound]);
        };
        match &mut node.body {
            Body::Dir { .. } => Expect::Err(vec![ErrKind::IsADirectory]),
            // Symlinks and special files are read-only.
            Body::Symlink(_) | Body::Other => Expect::Err(vec![ErrKind::Unsupported]),
            Body::File(d) => {
                let d = Arc::make_mut(d);
                let start = offset as usize;
                let end = start + data.len();
                if d.len() < end {
                    d.resize(end, 0);
                }
                d[start..end].copy_from_slice(data);
                self.touch(ino);
                Expect::Ok
            }
        }
    }

    pub fn set_len(&mut self, ino: Ino, len: u64) -> Expect {
        let Some(node) = self.nodes.get_mut(&ino) else {
            return Expect::Err(vec![ErrKind::NotFound]);
        };
        match &mut node.body {
            Body::Dir { .. } => Expect::Err(vec![ErrKind::IsADirectory]),
            // Symlinks and special files are read-only.
            Body::Symlink(_) | Body::Other => Expect::Err(vec![ErrKind::Unsupported]),
            Body::File(d) => {
                Arc::make_mut(d).resize(len as usize, 0);
                self.touch(ino);
                Expect::Ok
            }
        }
    }

    /// Drop one link `key` of `dir`; frees the inode at the last link.
    fn unlink(&mut self, dir: Ino, key: &[u16]) {
        let link = self.entries_mut(dir).remove(key).expect("link exists");
        let n = self.nodes.get_mut(&link.ino).unwrap();
        n.nlink -= 1;
        if n.nlink == 0 || n.is_dir() {
            self.nodes.remove(&link.ino);
        }
    }

    pub fn remove(&mut self, dir: Ino, name: &str) -> Expect {
        let Some(link) = self.lookup(dir, name).cloned() else {
            let mut errs = vec![ErrKind::NotFound];
            if !names::is_valid(name) {
                errs.push(ErrKind::InvalidName);
            }
            return Expect::Err(errs);
        };
        if let Some(e) = self.entries(link.ino) {
            if !e.is_empty() {
                return Expect::Err(vec![ErrKind::NotEmpty]);
            }
        }
        let key = self.rules.key(name);
        self.unlink(dir, &key);
        self.touch(dir);
        Expect::Ok
    }

    pub fn rename(
        &mut self,
        dir: Ino,
        name: &str,
        to_dir: Ino,
        to_name: &str,
        replace: bool,
    ) -> Expect {
        let src = self.lookup(dir, name).cloned();
        let mut errs = Vec::new();
        if src.is_none() {
            errs.push(ErrKind::NotFound);
            if !names::is_valid(name) {
                errs.push(ErrKind::InvalidName);
            }
        }
        if !names::is_valid(to_name) {
            errs.push(ErrKind::InvalidName);
        }
        if let Some(s) = &src {
            if self.nodes[&s.ino].is_dir() && self.is_ancestor(s.ino, to_dir) {
                // Into itself or a descendant: the error kind is not fixed.
                return Expect::AnyErr;
            }
        }
        if !errs.is_empty() {
            return Expect::Err(errs);
        }
        let src = src.unwrap();
        let src_key = self.rules.key(name);
        let dst_key = self.rules.key(to_name);
        if let Some(dst) = self.lookup(to_dir, to_name).cloned() {
            if dst.ino == src.ino {
                if dir == to_dir && src_key == dst_key {
                    // Same entry: new spelling (case-only or NFC/NFD rename).
                    self.entries_mut(dir).get_mut(&src_key).unwrap().name = names::stored(to_name);
                    self.touch(dir);
                    return Expect::Ok;
                }
                // Two links of one file: POSIX says "do nothing"; not fixed.
                return Expect::Skip;
            }
            if !replace || self.nodes[&dst.ino].is_dir() {
                // Only a file can be replaced.
                return Expect::Err(vec![ErrKind::AlreadyExists]);
            }
            if self.nodes[&src.ino].is_dir() {
                // A folder over a file: not fixed by the contract.
                return Expect::Skip;
            }
            self.unlink(to_dir, &dst_key);
        }
        let link = self.entries_mut(dir).remove(&src_key).unwrap();
        self.entries_mut(to_dir).insert(
            dst_key,
            Link {
                name: names::stored(to_name),
                ino: link.ino,
            },
        );
        if let Body::Dir { parent, .. } = &mut self.nodes.get_mut(&link.ino).unwrap().body {
            *parent = to_dir;
        }
        self.touch(dir);
        self.touch(to_dir);
        Expect::Ok
    }

    pub fn set_attrs(&mut self, ino: Ino, a: &SetAttributes) -> Expect {
        let Some(n) = self.nodes.get_mut(&ino) else {
            return Expect::Err(vec![ErrKind::NotFound]);
        };
        if let Some(t) = a.created {
            n.times.created = Some(t);
        }
        if let Some(t) = a.modified {
            n.times.modified = Some(t);
        }
        if let Some(t) = a.accessed {
            n.times.accessed = Some(t);
        }
        if let Some(h) = a.hidden {
            n.hidden_flag = Some(h);
        }
        Expect::Ok
    }
}
