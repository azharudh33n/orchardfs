//! Checks every `hfsplus*` / `hfsx*` fixture in `tests/fixtures` against its
//! manifest (schema in `tests/fixtures/README.md`). Passes with a note when
//! no fixtures are present.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use orchardfs_hfsplus::HfsPlus;
use orchardfs_partition::{scan, VolumeKind};
use orchardfs_vfs::{
    resolve_path, BlockDevice, FileDevice, FileKind, Filesystem, FsType, SubDevice,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// `tests/fixtures`, or `ORCHARD_FIXTURES_DIR` when set.
fn fixtures_dir() -> PathBuf {
    std::env::var_os("ORCHARD_FIXTURES_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures"))
}

#[test]
fn hfs_fixtures_match_manifests() {
    let dir = fixtures_dir();
    let mut manifests: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    manifests.retain(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.ends_with(".manifest.json")
            && (name.starts_with("hfsplus") || name.starts_with("hfsx"))
    });
    manifests.sort();
    if manifests.is_empty() {
        eprintln!(
            "note: no hfsplus*/hfsx* fixtures in {}; skipping",
            dir.display()
        );
        return;
    }
    let mut failures = Vec::new();
    for m in &manifests {
        match check_fixture(m) {
            Ok(n) => eprintln!("{}: {n} entries OK", m.display()),
            Err(e) => failures.push(format!("{}:\n{e}", m.display())),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

fn check_fixture(manifest_path: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(manifest_path).map_err(|e| e.to_string())?;
    let manifest: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let file_name = manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let stem = file_name.trim_end_matches(".manifest.json");
    let image = manifest_path.with_file_name(format!("{stem}.img.gz"));

    // Gunzip to a temporary raw image.
    let mut tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    let gz = File::open(&image).map_err(|e| format!("{}: {e}", image.display()))?;
    io::copy(&mut flate2::read::MultiGzDecoder::new(gz), &mut tmp).map_err(|e| e.to_string())?;

    let dev: Arc<dyn BlockDevice> =
        Arc::new(FileDevice::open(tmp.path()).map_err(|e| e.to_string())?);
    let vols = scan(&*dev).map_err(|e| e.to_string())?;
    let vol = vols
        .iter()
        .find(|v| matches!(v.kind, VolumeKind::HfsPlus | VolumeKind::Hfsx))
        .ok_or("no HFS+ volume found by orchardfs_partition::scan")?;
    let sub = SubDevice::new(dev.clone(), vol.offset, vol.len).map_err(|e| e.to_string())?;
    let fs = HfsPlus::open(Arc::new(sub)).map_err(|e| format!("open: {e}"))?;
    for w in fs.warnings() {
        eprintln!("{stem}: warning: {w}");
    }

    let mut errors = Vec::new();
    let info = fs.volume_info();
    if let Some(label) = manifest["volume_name"].as_str() {
        if info.label != label {
            errors.push(format!("label {:?}, manifest {label:?}", info.label));
        }
    }
    if let Some(cs) = manifest["case_sensitive"].as_bool() {
        if info.case_sensitive != cs {
            errors.push(format!(
                "case_sensitive {}, manifest {cs}",
                info.case_sensitive
            ));
        }
    }
    let want_type = match manifest["fs"].as_str() {
        Some("hfsx") => Some(FsType::Hfsx),
        Some("hfsplus") => Some(FsType::HfsPlus),
        _ => None,
    };
    if want_type.is_some_and(|t| t != info.fs_type) {
        errors.push(format!(
            "fs type {:?}, manifest {want_type:?}",
            info.fs_type
        ));
    }

    let entries = manifest["entries"].as_array().cloned().unwrap_or_default();
    let mut inodes: HashMap<u64, u64> = HashMap::new();
    let mut ids: HashMap<u64, u64> = HashMap::new();
    let mut listed = BTreeSet::new();
    for entry in &entries {
        let path = entry["path"].as_str().unwrap_or_default();
        listed.insert(path.to_string());
        if let Err(e) = check_entry(&fs, entry, &mut inodes, &mut ids) {
            errors.push(format!("{path:?}: {e}"));
        }
    }

    // Anything on the volume the manifest does not list (informational).
    let mut extra = Vec::new();
    let walked = orchardfs_hfsplus::walk(&fs, &mut |p, _, _| {
        if !listed.contains(p) {
            extra.push(p.to_string());
        }
        Ok(())
    });
    if let Err(e) = walked {
        errors.push(format!("walk: {e}"));
    }
    if !extra.is_empty() {
        eprintln!(
            "{stem}: {} entries not in manifest, e.g. {:?}",
            extra.len(),
            &extra[..extra.len().min(5)]
        );
    }
    if errors.is_empty() {
        Ok(entries.len())
    } else {
        Err(errors.join("\n"))
    }
}

fn check_entry(
    fs: &HfsPlus,
    entry: &Value,
    inodes: &mut HashMap<u64, u64>,
    ids: &mut HashMap<u64, u64>,
) -> Result<(), String> {
    let path = entry["path"].as_str().ok_or("no path")?;
    let de = resolve_path(fs, path).map_err(|e| format!("resolve: {e}"))?;
    let meta = fs.metadata(de.id).map_err(|e| format!("metadata: {e}"))?;
    let kind = match entry["type"].as_str() {
        Some("file") => FileKind::File,
        Some("dir") => FileKind::Directory,
        Some("symlink") => FileKind::Symlink,
        other => return Err(format!("unknown type {other:?}")),
    };
    if de.kind != kind || meta.kind != kind {
        return Err(format!(
            "kind {:?}/{:?}, manifest {kind:?}",
            de.kind, meta.kind
        ));
    }
    if kind == FileKind::File {
        if let Some(size) = entry["size"].as_u64() {
            if meta.size != size {
                return Err(format!("size {}, manifest {size}", meta.size));
            }
        }
        if let Some(want) = entry["sha256"].as_str() {
            let got = sha256_of(fs, de.id, meta.size)?;
            if !got.eq_ignore_ascii_case(want) {
                return Err(format!("sha256 {got}, manifest {want}"));
            }
        }
        if let Some(nlink) = entry["nlink"].as_u64() {
            if u64::from(meta.link_count) != nlink {
                return Err(format!("link count {}, manifest {nlink}", meta.link_count));
            }
        }
    }
    if kind == FileKind::Symlink {
        if let Some(target) = entry["target"].as_str() {
            let got = fs.read_link(de.id).map_err(|e| format!("read_link: {e}"))?;
            if got != target {
                return Err(format!("symlink target {got:?}, manifest {target:?}"));
            }
        }
    }
    if let Some(want) = entry["xattrs"].as_object() {
        let names: BTreeSet<String> = fs
            .list_xattrs(de.id)
            .map_err(|e| format!("list_xattrs: {e}"))?
            .into_iter()
            .collect();
        let want_names: BTreeSet<String> = want.keys().cloned().collect();
        if names != want_names {
            return Err(format!("xattrs {names:?}, manifest {want_names:?}"));
        }
        for (name, hex) in want {
            let got = fs
                .get_xattr(de.id, name)
                .map_err(|e| format!("get_xattr {name}: {e}"))?
                .ok_or(format!("xattr {name} missing"))?;
            let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            if !got_hex.eq_ignore_ascii_case(hex.as_str().unwrap_or_default()) {
                return Err(format!("xattr {name} = {got_hex}, manifest {hex}"));
            }
        }
    }
    // Entries with the same manifest inode must share one node ID, and
    // different inodes must not.
    if let Some(inode) = entry["inode"].as_u64() {
        if *inodes.entry(inode).or_insert(de.id) != de.id
            || *ids.entry(de.id).or_insert(inode) != inode
        {
            return Err(format!(
                "node id {} does not match hard link grouping of inode {inode}",
                de.id
            ));
        }
    }
    Ok(())
}

fn sha256_of(fs: &HfsPlus, id: u64, size: u64) -> Result<String, String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    loop {
        let n = fs
            .read(id, off, &mut buf)
            .map_err(|e| format!("read at {off}: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
    if off != size {
        return Err(format!("read {off} bytes, size is {size}"));
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
