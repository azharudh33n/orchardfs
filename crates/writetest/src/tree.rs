//! Whole-tree snapshots of the model and of a volume, and their comparison.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use orchardfs_vfs::{DirEntry, FileKind, Filesystem, NodeId};
use sha2::{Digest, Sha256};

use crate::model::{Body, Ino, Model, Times, ROOT};
use crate::names::NameRules;

const MAX_DEPTH: usize = 128;

/// One entry of a tree snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// `/`-separated path from the root, names as stored.
    pub path: String,
    pub kind: FileKind,
    /// File size (files) or target length (symlinks); 0 for directories.
    pub size: u64,
    pub sha256: Option<[u8; 32]>,
    pub target: Option<String>,
    /// Model inode or volume node ID: used to compare hard-link groups.
    pub id: u64,
    /// Link count (files only).
    pub nlink: Option<u32>,
    /// `None` when the model does not know it.
    pub hidden: Option<bool>,
    pub times: Times,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl Model {
    /// Snapshot of the model. `content` also hashes file data.
    pub fn tree(&self, content: bool) -> Vec<TreeEntry> {
        self.walk()
            .into_iter()
            .map(|(path, ino)| {
                let n = &self.nodes[&ino];
                let name = path.last().unwrap();
                let (size, sha, target) = match &n.body {
                    Body::File(d) => (d.len() as u64, content.then(|| sha256(d)), None),
                    Body::Symlink(t) => (t.len() as u64, None, Some(t.clone())),
                    Body::Dir { .. } | Body::Other => (0, None, None),
                };
                TreeEntry {
                    path: path.join("/"),
                    kind: n.kind(),
                    size,
                    sha256: sha,
                    target,
                    id: ino,
                    nlink: matches!(n.body, Body::File(_)).then_some(n.nlink),
                    hidden: self.expected_hidden(name, ino),
                    times: n.times,
                }
            })
            .collect()
    }
}

/// Read a whole file through the [`Filesystem`] trait.
pub fn read_all(fs: &dyn Filesystem, id: NodeId, size: u64) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; size as usize];
    let mut done = 0;
    while done < out.len() {
        let n = fs
            .read(id, done as u64, &mut out[done..])
            .map_err(|e| format!("read of node {id} at {done}: {e}"))?;
        if n == 0 {
            return Err(format!(
                "node {id}: read returned end of file at {done}, size is {size}"
            ));
        }
        done += n;
    }
    // A read at the end must return 0.
    let mut one = [0u8; 1];
    match fs.read(id, size, &mut one) {
        Ok(0) => Ok(out),
        Ok(_) => Err(format!("node {id}: data past its size {size}")),
        Err(e) => Err(format!("node {id}: read at end of file: {e}")),
    }
}

/// `read_dir` of `dir`, checked to be in the volume's key order.
pub fn list_dir(
    fs: &dyn Filesystem,
    rules: NameRules,
    dir: NodeId,
) -> Result<Vec<DirEntry>, String> {
    let entries = fs
        .read_dir(dir)
        .map_err(|e| format!("read_dir of node {dir}: {e}"))?;
    for w in entries.windows(2) {
        if rules.key(&w[0].name) >= rules.key(&w[1].name) {
            return Err(format!(
                "read_dir of node {dir} not in catalog order: {:?} then {:?}",
                w[0].name, w[1].name
            ));
        }
    }
    Ok(entries)
}

/// Snapshot of a volume. Fails on any read error.
pub fn volume_tree(
    fs: &dyn Filesystem,
    rules: NameRules,
    content: bool,
) -> Result<Vec<TreeEntry>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::from([fs.root()]);
    walk_volume(fs, rules, fs.root(), "", 0, content, &mut seen, &mut out)?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_volume(
    fs: &dyn Filesystem,
    rules: NameRules,
    dir: NodeId,
    prefix: &str,
    depth: usize,
    content: bool,
    seen: &mut HashSet<NodeId>,
    out: &mut Vec<TreeEntry>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("directory tree too deep (loop?)".into());
    }
    for e in list_dir(fs, rules, dir)? {
        let path = if prefix.is_empty() {
            e.name.clone()
        } else {
            format!("{prefix}/{}", e.name)
        };
        let m = fs
            .metadata(e.id)
            .map_err(|err| format!("metadata of {path:?}: {err}"))?;
        if m.kind != e.kind {
            return Err(format!(
                "{path:?}: read_dir says {:?}, metadata says {:?}",
                e.kind, m.kind
            ));
        }
        let (sha, target) = match e.kind {
            FileKind::File if content => (Some(sha256(&read_all(fs, e.id, m.size)?)), None),
            FileKind::Symlink => (
                None,
                Some(
                    fs.read_link(e.id)
                        .map_err(|err| format!("read_link of {path:?}: {err}"))?,
                ),
            ),
            _ => (None, None),
        };
        out.push(TreeEntry {
            path: path.clone(),
            kind: e.kind,
            size: if e.kind == FileKind::Directory {
                0
            } else {
                m.size
            },
            sha256: sha,
            target,
            id: e.id,
            nlink: (e.kind == FileKind::File).then_some(m.link_count),
            hidden: Some(m.hidden),
            times: Times {
                created: m.created,
                modified: m.modified,
                accessed: m.accessed,
            },
        });
        if e.kind == FileKind::Directory {
            if !seen.insert(e.id) {
                return Err(format!("{path:?}: directory reached twice"));
            }
            walk_volume(fs, rules, e.id, &path, depth + 1, content, seen, out)?;
        }
    }
    Ok(())
}

/// What to compare besides names, kinds and sizes.
#[derive(Debug, Clone, Copy)]
pub struct Compare {
    pub content: bool,
    pub attributes: bool,
    pub link_groups: bool,
}

/// Differences between the model tree `want` and the volume tree `got`
/// (at most `limit`).
pub fn diff(want: &[TreeEntry], got: &[TreeEntry], how: Compare, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let got_by_path: HashMap<&str, &TreeEntry> = got.iter().map(|e| (e.path.as_str(), e)).collect();
    let want_paths: HashSet<&str> = want.iter().map(|e| e.path.as_str()).collect();
    let mut want_to_got: HashMap<u64, u64> = HashMap::new();
    let mut got_to_want: HashMap<u64, u64> = HashMap::new();
    for w in want {
        let Some(g) = got_by_path.get(w.path.as_str()) else {
            out.push(format!("missing on volume: {:?} ({:?})", w.path, w.kind));
            continue;
        };
        if w.kind != g.kind {
            out.push(format!(
                "{:?}: kind {:?}, volume has {:?}",
                w.path, w.kind, g.kind
            ));
            continue;
        }
        if w.kind != FileKind::Directory && w.size != g.size {
            out.push(format!(
                "{:?}: size {}, volume has {}",
                w.path, w.size, g.size
            ));
        }
        if how.content && w.sha256.is_some() && w.sha256 != g.sha256 {
            out.push(format!("{:?}: content differs", w.path));
        }
        if w.target.is_some() && w.target != g.target {
            out.push(format!(
                "{:?}: symlink target {:?}, volume has {:?}",
                w.path, w.target, g.target
            ));
        }
        if how.attributes {
            if w.nlink.is_some() && w.nlink != g.nlink {
                out.push(format!(
                    "{:?}: link count {:?}, volume has {:?}",
                    w.path, w.nlink, g.nlink
                ));
            }
            if w.hidden.is_some() && w.hidden != g.hidden {
                out.push(format!(
                    "{:?}: hidden {:?}, volume has {:?}",
                    w.path, w.hidden, g.hidden
                ));
            }
            for (what, a, b) in [
                ("created", w.times.created, g.times.created),
                ("modified", w.times.modified, g.times.modified),
                ("accessed", w.times.accessed, g.times.accessed),
            ] {
                if a.is_some() && a != b {
                    out.push(format!("{:?}: {what} {a:?}, volume has {b:?}", w.path));
                }
            }
        }
        if how.link_groups {
            let a = *want_to_got.entry(w.id).or_insert(g.id);
            let b = *got_to_want.entry(g.id).or_insert(w.id);
            if a != g.id || b != w.id {
                out.push(format!(
                    "{:?}: hard-link identity differs (model inode {}, volume node {})",
                    w.path, w.id, g.id
                ));
            }
        }
    }
    for g in got {
        if !want_paths.contains(g.path.as_str()) {
            out.push(format!("extra on volume: {:?} ({:?})", g.path, g.kind));
        }
    }
    out.truncate(limit);
    out
}

/// Build a model from what a volume shows (the starting state of a test).
pub fn load_model(fs: &dyn Filesystem, rules: NameRules) -> Result<Model, String> {
    let mut model = Model::new(rules);
    let mut ids: HashMap<NodeId, Ino> = HashMap::from([(fs.root(), ROOT)]);
    load_dir(fs, rules, fs.root(), ROOT, 0, &mut model, &mut ids)?;
    Ok(model)
}

fn load_dir(
    fs: &dyn Filesystem,
    rules: NameRules,
    dir: NodeId,
    mdir: Ino,
    depth: usize,
    model: &mut Model,
    ids: &mut HashMap<NodeId, Ino>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("directory tree too deep".into());
    }
    for e in list_dir(fs, rules, dir)? {
        if let Some(&ino) = ids.get(&e.id) {
            if e.kind == FileKind::Directory {
                return Err(format!("directory hard link {:?} is not modeled", e.name));
            }
            model.insert_link(mdir, &e.name, ino);
            continue;
        }
        let m = fs
            .metadata(e.id)
            .map_err(|err| format!("{:?}: {err}", e.name))?;
        let body = match e.kind {
            FileKind::Directory => Body::Dir {
                parent: mdir,
                entries: Default::default(),
            },
            FileKind::File => Body::File(std::sync::Arc::new(read_all(fs, e.id, m.size)?)),
            FileKind::Symlink => Body::Symlink(
                fs.read_link(e.id)
                    .map_err(|err| format!("{:?}: {err}", e.name))?,
            ),
            FileKind::Other => Body::Other,
        };
        let times = Times {
            created: m.created,
            modified: m.modified,
            accessed: m.accessed,
        };
        let ino = model.insert(mdir, &e.name, body, times);
        let node = model.nodes.get_mut(&ino).unwrap();
        node.hidden_flag = match (m.hidden, e.name.starts_with('.')) {
            (false, _) => Some(false),
            (true, true) => None,
            (true, false) => Some(true),
        };
        node.multi_link = m.link_count > 1 && e.kind == FileKind::File;
        ids.insert(e.id, ino);
        if e.kind == FileKind::Directory {
            load_dir(fs, rules, e.id, ino, depth + 1, model, ids)?;
        }
    }
    Ok(())
}
