//! Checks the reader against real macOS-made APFS images.
//!
//! For every `tests/fixtures/apfs*.manifest.json` the matching `.img.gz` is
//! unpacked to a temporary file, the APFS container is found with
//! `orchardfs_partition::scan`, volume 0 is opened and every manifest entry is
//! verified. Encrypted fixtures must refuse `open_volume` and a wrong
//! password, then open with their password and verify like the others.
//! With no fixtures present the test passes and prints a note.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use orchardfs_apfs::Container;
use orchardfs_partition::VolumeKind;
use orchardfs_vfs::{resolve_path, Error, FileDevice, FileKind, Filesystem, SubDevice};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

/// Password of `apfs-encrypted` (see `tests/fixtures/SOURCE.md`).
const ENCRYPTED_PASSWORD: &str = "orchard-test-password";

/// `ORCHARD_APFS_FIXTURES` overrides the directory (used to self-test this
/// harness with a synthetic image).
fn fixtures_dir() -> PathBuf {
    match std::env::var_os("ORCHARD_APFS_FIXTURES") {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures"),
    }
}

/// Deletes the unpacked image when dropped.
struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn gunzip(src: &Path, name: &str) -> io::Result<TempImage> {
    let dst =
        std::env::temp_dir().join(format!("orchardfs-apfs-{name}-{}.img", std::process::id()));
    let guard = TempImage(dst.clone());
    let mut dec = flate2::bufread::MultiGzDecoder::new(BufReader::new(File::open(src)?));
    let mut out = BufWriter::new(File::create(&dst)?);
    io::copy(&mut dec, &mut out)?;
    drop(out);
    Ok(guard)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Swap ASCII case so a case-insensitive lookup has to fold.
fn mangle(path: &str) -> String {
    path.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect::<String>()
        .nfc()
        .collect()
}

/// Read a whole file, returning its SHA-256 and length.
fn sha256_of(fs: &dyn Filesystem, id: u64) -> orchardfs_vfs::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    loop {
        let n = fs.read(id, off, &mut buf)?;
        if n == 0 {
            return Ok((hex(&h.finalize()), off));
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
}

/// Reads at odd offsets and lengths (crossing 512-byte AES-XTS units and
/// blocks) must return the same bytes as one whole-file read.
fn unaligned_reads_agree(fs: &dyn Filesystem, id: u64, len: u64) -> Result<(), String> {
    if len == 0 || len > 1 << 20 {
        return Ok(());
    }
    let mut whole = vec![0u8; len as usize];
    let n = fs.read(id, 0, &mut whole).map_err(|e| e.to_string())?;
    if n as u64 != len {
        return Err(format!("whole read returned {n} of {len} bytes"));
    }
    for (off, size) in [(len / 3, 777u64), (len.saturating_sub(5), 9), (1, 4097)] {
        let mut part = vec![0u8; size as usize];
        let got = fs.read(id, off, &mut part).map_err(|e| e.to_string())?;
        let want = &whole[off as usize..(off + size).min(len) as usize];
        if &part[..got] != want {
            return Err(format!("read of {size} bytes at {off} differs"));
        }
    }
    Ok(())
}

fn check_fixture(manifest_path: &Path) -> Vec<String> {
    let mut errs = Vec::new();
    let text = fs::read_to_string(manifest_path).expect("read manifest");
    let m: Value = serde_json::from_str(&text).expect("parse manifest");
    let name = m["name"].as_str().unwrap_or("unnamed").to_string();
    let image = manifest_path.with_file_name(format!("{name}.img.gz"));
    assert!(image.exists(), "{name}: missing image {}", image.display());

    let tmp = gunzip(&image, &name).expect("gunzip image");
    let dev = Arc::new(FileDevice::open(&tmp.0).expect("open image"));
    let found = orchardfs_partition::scan(dev.as_ref()).expect("partition scan");
    let part = found
        .iter()
        .find(|v| v.kind == VolumeKind::ApfsContainer)
        .unwrap_or_else(|| panic!("{name}: no APFS container in {found:?}"));
    let sub = SubDevice::new(dev.clone(), part.offset, part.len).expect("sub-device");
    let container =
        Container::open(Arc::new(sub)).unwrap_or_else(|e| panic!("{name}: open container: {e}"));
    let volumes = container.volumes();
    println!(
        "{name}: container xid {} volumes {volumes:?}",
        container.xid()
    );
    let first = volumes
        .first()
        .unwrap_or_else(|| panic!("{name}: no volumes"));
    let vol = if name.contains("encrypted") {
        assert!(first.encrypted, "{name}: volume not reported as encrypted");
        match container.open_volume(first.index) {
            Err(Error::Unsupported(what)) => assert!(what.contains("encrypted"), "{name}: {what}"),
            other => panic!("{name}: open_volume without a password gave {other:?}"),
        }
        match container.open_encrypted_volume(first.index, "not-the-password") {
            Err(e) => assert!(
                orchardfs_apfs::is_wrong_password(&e),
                "{name}: wrong password gave {e}"
            ),
            Ok(_) => panic!("{name}: wrong password opened the volume"),
        }
        println!(
            "{name}: refused without a password and with a wrong one; hint {:?}",
            container.volume_password_hint(first.index)
        );
        container
            .open_encrypted_volume(first.index, ENCRYPTED_PASSWORD)
            .unwrap_or_else(|e| panic!("{name}: unlock with the password: {e}"))
    } else {
        container
            .open_volume(first.index)
            .unwrap_or_else(|e| panic!("{name}: open volume: {e}"))
    };
    let fs: &dyn Filesystem = &vol;
    let info = fs.volume_info();

    if let Some(label) = m["volume_name"].as_str() {
        if info.label != label {
            errs.push(format!(
                "{name}: label {:?}, expected {label:?}",
                info.label
            ));
        }
    }
    let case_sensitive = m["case_sensitive"].as_bool().unwrap_or(false);
    if info.case_sensitive != case_sensitive {
        errs.push(format!(
            "{name}: case_sensitive {}, expected {case_sensitive}",
            info.case_sensitive
        ));
    }

    let entries = m["entries"].as_array().cloned().unwrap_or_default();
    let mut inode_ids: HashMap<u64, u64> = HashMap::new();
    let mut id_inodes: HashMap<u64, u64> = HashMap::new();
    let mut checked = 0usize;
    for e in &entries {
        let path = e["path"].as_str().unwrap_or_default();
        let ctx = format!("{name}:{path}");
        let entry = match resolve_path(fs, path) {
            Ok(entry) => entry,
            Err(err) => {
                errs.push(format!("{ctx}: lookup failed: {err}"));
                continue;
            }
        };
        let want_kind = match e["type"].as_str() {
            Some("dir") => FileKind::Directory,
            Some("symlink") => FileKind::Symlink,
            _ => FileKind::File,
        };
        if entry.kind != want_kind {
            errs.push(format!(
                "{ctx}: kind {:?}, expected {want_kind:?}",
                entry.kind
            ));
            continue;
        }
        let meta = match fs.metadata(entry.id) {
            Ok(meta) => meta,
            Err(err) => {
                errs.push(format!("{ctx}: metadata failed: {err}"));
                continue;
            }
        };
        if meta.kind != want_kind {
            errs.push(format!("{ctx}: metadata kind {:?}", meta.kind));
        }
        match want_kind {
            FileKind::File => {
                if let Some(size) = e["size"].as_u64() {
                    if meta.size != size {
                        errs.push(format!("{ctx}: size {}, expected {size}", meta.size));
                    }
                }
                match sha256_of(fs, entry.id) {
                    Ok((sum, len)) => {
                        if Some(sum.as_str()) != e["sha256"].as_str() && e["sha256"].is_string() {
                            errs.push(format!(
                                "{ctx}: sha256 {sum} over {len} bytes, expected {}",
                                e["sha256"]
                            ));
                        }
                        if let Err(msg) = unaligned_reads_agree(fs, entry.id, len) {
                            errs.push(format!("{ctx}: {msg}"));
                        }
                    }
                    Err(Error::Unsupported(what)) if e["compressed"].as_bool() == Some(true) => {
                        println!("note: {ctx}: compressed file not readable: {what}");
                    }
                    Err(err) => errs.push(format!("{ctx}: read failed: {err}")),
                }
                if let Some(nlink) = e["nlink"].as_u64() {
                    if u64::from(meta.link_count) != nlink {
                        errs.push(format!(
                            "{ctx}: link_count {}, expected {nlink}",
                            meta.link_count
                        ));
                    }
                }
            }
            FileKind::Symlink => {
                let target = e["target"].as_str().unwrap_or_default();
                match fs.read_link(entry.id) {
                    Ok(t) if t == target => {}
                    Ok(t) => errs.push(format!("{ctx}: target {t:?}, expected {target:?}")),
                    Err(err) => errs.push(format!("{ctx}: read_link failed: {err}")),
                }
            }
            _ => {}
        }
        if let Some(xattrs) = e["xattrs"].as_object() {
            let listed = fs.list_xattrs(entry.id).unwrap_or_default();
            for (xname, xval) in xattrs {
                let want = xval.as_str().and_then(unhex);
                match fs.get_xattr(entry.id, xname) {
                    Ok(Some(v)) if Some(&v) == want.as_ref() => {}
                    Ok(Some(v)) => errs.push(format!(
                        "{ctx}: xattr {xname} = {}, expected {xval}",
                        hex(&v)
                    )),
                    Ok(None) => errs.push(format!("{ctx}: xattr {xname} missing")),
                    Err(err) => errs.push(format!("{ctx}: xattr {xname} failed: {err}")),
                }
                if !listed.contains(xname) {
                    errs.push(format!("{ctx}: xattr {xname} not listed in {listed:?}"));
                }
            }
        }
        if let Some(inode) = e["inode"].as_u64() {
            if want_kind == FileKind::File {
                if let Some(prev) = inode_ids.insert(inode, entry.id) {
                    if prev != entry.id {
                        errs.push(format!(
                            "{ctx}: hard link has node {}, sibling has {prev}",
                            entry.id
                        ));
                    }
                }
                if let Some(prev) = id_inodes.insert(entry.id, inode) {
                    if prev != inode {
                        errs.push(format!(
                            "{ctx}: node {} shared by inodes {prev} and {inode}",
                            entry.id
                        ));
                    }
                }
            }
        }
        if !case_sensitive {
            let mangled = mangle(path);
            match resolve_path(fs, &mangled) {
                Ok(other) if other.id == entry.id => {}
                Ok(other) => errs.push(format!("{ctx}: {mangled:?} resolved to node {}", other.id)),
                Err(err) => errs.push(format!(
                    "{ctx}: case-insensitive lookup of {mangled:?} failed: {err}"
                )),
            }
        }
        checked += 1;
    }
    println!(
        "{name}: checked {checked} of {} entries, {} problems",
        entries.len(),
        errs.len()
    );
    errs
}

#[test]
fn apfs_fixtures_match_manifests() {
    let dir = fixtures_dir();
    let mut manifests: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("apfs") && n.ends_with(".manifest.json"))
                })
                .collect()
        })
        .unwrap_or_default();
    manifests.sort();
    if manifests.is_empty() {
        println!("note: no APFS fixtures in {}; skipping", dir.display());
        return;
    }
    let errs: Vec<String> = manifests.iter().flat_map(|p| check_fixture(p)).collect();
    assert!(
        errs.is_empty(),
        "{} fixture problems:\n{}",
        errs.len(),
        errs.join("\n")
    );
}
