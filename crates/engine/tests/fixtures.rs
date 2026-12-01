//! Opens every macOS-made fixture in `tests/fixtures/` and checks the volume
//! list against its manifest. Passes with a note when no fixtures exist.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};

use orchardfs_engine::{fs_type_name, open_image, open_volumes};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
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
        std::env::temp_dir().join(format!("orchard-engine-{name}-{}.img", std::process::id()));
    let guard = TempImage(dst.clone());
    let mut dec = flate2::bufread::MultiGzDecoder::new(BufReader::new(File::open(src)?));
    let mut out = BufWriter::new(File::create(&dst)?);
    io::copy(&mut dec, &mut out)?;
    drop(out);
    Ok(guard)
}

/// First path components of the manifest entries (the root listing).
fn top_level_names(manifest: &Value) -> Vec<String> {
    let mut names: Vec<String> = manifest["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["path"].as_str())
        .filter_map(|p| p.split('/').next())
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Compare names ignoring Unicode normalization (HFS+ stores NFD).
fn same_name(a: &str, b: &str) -> bool {
    a.nfd().eq(b.nfd())
}

#[test]
fn fixtures_open_with_expected_volumes() {
    let dir = fixtures_dir();
    let mut manifests: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    manifests.retain(|p| p.to_string_lossy().ends_with(".manifest.json"));
    manifests.sort();
    if manifests.is_empty() {
        eprintln!("note: no fixtures in {}; nothing to check", dir.display());
        return;
    }
    for manifest_path in manifests {
        let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        let name = manifest["name"].as_str().unwrap().to_string();
        let gz = dir.join(format!("{name}.img.gz"));
        if !gz.exists() {
            eprintln!("note: {} missing, skipped", gz.display());
            continue;
        }
        let img = gunzip(&gz, &name).unwrap();
        let vols = open_volumes(open_image(&img.0).unwrap()).unwrap();
        eprintln!("{name}: {vols:?}");
        let want_fs = manifest["fs"].as_str().unwrap();
        let want_name = manifest["volume_name"].as_str().unwrap();
        let vol = vols
            .iter()
            .find(|v| v.name == want_name && fs_type_name(v.fs_type) == want_fs)
            .unwrap_or_else(|| panic!("{name}: no {want_fs} volume named {want_name} in {vols:?}"));
        // Encrypted APFS is listed locked, and opens only with the password.
        if name.contains("encrypted") {
            assert!(vol.encrypted, "{name}: not flagged encrypted");
            assert!(vol.is_locked(), "{name}: not locked: {vol:?}");
            let dev = open_image(&img.0).unwrap();
            assert!(matches!(
                orchardfs_engine::unlock(dev.clone(), &vol.id_suffix, "wrong"),
                Err(orchardfs_engine::UnlockError::WrongPassword)
            ));
            let fs = orchardfs_engine::unlock(dev, &vol.id_suffix, "orchard-test-password")
                .unwrap_or_else(|e| panic!("{name}: unlock: {e}"));
            let root: Vec<String> = fs
                .read_dir(fs.root())
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert!(
                root.iter().any(|n| n == "secret.txt"),
                "{name}: root {root:?}"
            );
            continue;
        }
        assert!(!vol.encrypted, "{name}: flagged encrypted");
        let fs = vol
            .fs
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: volume not opened: {:?}", vol.unavailable_reason));
        assert_eq!(
            fs.volume_info().case_sensitive,
            manifest["case_sensitive"].as_bool().unwrap(),
            "{name}: case sensitivity"
        );
        let root: Vec<String> = fs
            .read_dir(fs.root())
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        for want in top_level_names(&manifest) {
            assert!(
                root.iter().any(|n| same_name(n, &want)),
                "{name}: root listing {root:?} lacks {want}"
            );
        }
    }
}
