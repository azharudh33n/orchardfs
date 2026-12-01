//! Walk a whole volume through the [`Filesystem`] trait (for the CLI,
//! examples and tests). Works with any filesystem implementation.

use std::collections::HashSet;

use orchardfs_vfs::{DirEntry, Error, FileKind, Filesystem, Metadata, NodeId, Result};

const MAX_DEPTH: usize = 256;

/// Visit every entry below the root, depth first, entries of a directory
/// sorted by name. `visit` gets the `/`-separated path relative to the root.
///
/// Each directory is entered once, so directory hard links that point back
/// up the tree do not loop.
pub fn walk(
    fs: &dyn Filesystem,
    visit: &mut dyn FnMut(&str, &DirEntry, &Metadata) -> Result<()>,
) -> Result<()> {
    let mut seen = HashSet::from([fs.root()]);
    walk_dir(fs, fs.root(), "", 0, &mut seen, visit)
}

fn walk_dir(
    fs: &dyn Filesystem,
    dir: NodeId,
    prefix: &str,
    depth: usize,
    seen: &mut HashSet<NodeId>,
    visit: &mut dyn FnMut(&str, &DirEntry, &Metadata) -> Result<()>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::Corrupt(format!(
            "directory tree deeper than {MAX_DEPTH}"
        )));
    }
    let mut entries = fs.read_dir(dir)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for e in entries {
        let path = if prefix.is_empty() {
            e.name.clone()
        } else {
            format!("{prefix}/{}", e.name)
        };
        let meta = fs.metadata(e.id)?;
        visit(&path, &e, &meta)?;
        if e.kind == FileKind::Directory && seen.insert(e.id) {
            walk_dir(fs, e.id, &path, depth + 1, seen, visit)?;
        }
    }
    Ok(())
}
