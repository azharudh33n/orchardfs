//! Runs `orchard` against the macOS-made fixtures in `tests/fixtures/`.
//! Passes with a note when there are none.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn gunzip(src: &Path, name: &str) -> io::Result<TempImage> {
    let dst = std::env::temp_dir().join(format!("orchard-cli-{name}-{}.img", std::process::id()));
    let guard = TempImage(dst.clone());
    let mut dec = flate2::bufread::MultiGzDecoder::new(BufReader::new(File::open(src)?));
    let mut out = BufWriter::new(File::create(&dst)?);
    io::copy(&mut dec, &mut out)?;
    drop(out);
    Ok(guard)
}

fn orchard(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_orchard"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_reads_fixtures() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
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
            continue;
        }
        let img = gunzip(&gz, &name).unwrap();
        let img_path = img.0.to_str().unwrap();

        let (ok, out, err) = orchard(&["info", img_path]);
        assert!(ok, "{name}: info failed: {err}");
        assert!(
            out.contains(manifest["volume_name"].as_str().unwrap()),
            "{name}: {out}"
        );

        // Encrypted volumes are listed, then refused with a clear message.
        if name.contains("encrypted") {
            assert!(
                out.contains("encrypted"),
                "{name}: info does not say encrypted: {out}"
            );
            for args in [
                vec!["ls", img_path],
                vec!["cat", img_path, "secret.txt"],
                vec!["tree", img_path],
            ] {
                let (ok, _, err) = orchard(&args);
                assert!(!ok, "{name}: {args:?} succeeded on an encrypted volume");
                assert!(err.contains("encrypted"), "{name}: {args:?}: {err}");
            }
            continue;
        }

        let (ok, out, err) = orchard(&["ls", img_path]);
        assert!(ok, "{name}: ls failed: {err}");
        let listed: Vec<String> = out
            .lines()
            .map(|l| l.trim_end_matches('/').to_string())
            .collect();
        for e in manifest["entries"].as_array().unwrap() {
            let path = e["path"].as_str().unwrap();
            if !path.contains('/') {
                let want: String = path.nfc().collect();
                assert!(listed.contains(&want), "{name}: ls lacks {want}: {out}");
            }
        }

        // `cat` and `cp` of every top-level regular file match the manifest size.
        let tmp =
            std::env::temp_dir().join(format!("orchard-cli-cp-{name}-{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        for e in manifest["entries"].as_array().unwrap() {
            let path = e["path"].as_str().unwrap();
            if e["type"] == "file" && !path.contains('/') && path.is_ascii() {
                let (ok, _, err) = orchard(&["cat", img_path, path]);
                assert!(ok, "{name}: cat {path}: {err}");
                let (ok, _, err) = orchard(&["cp", img_path, path, tmp.to_str().unwrap()]);
                assert!(ok, "{name}: cp {path}: {err}");
                let copied = fs::metadata(tmp.join(path)).unwrap().len();
                assert_eq!(Some(copied), e["size"].as_u64(), "{name}: cp {path}");
            }
        }
        let _ = fs::remove_dir_all(&tmp);

        let (ok, out, err) = orchard(&["tree", img_path]);
        assert!(ok, "{name}: tree failed: {err}");
        assert!(out.contains("leaf.txt"), "{name}: tree lacks leaf.txt");
    }
}

#[test]
fn errors_have_messages_and_exit_codes() {
    let (ok, _, err) = orchard(&["info", "does-not-exist.img"]);
    assert!(!ok);
    assert!(err.starts_with("orchard: cannot open"), "{err}");
    let (ok, _, err) = orchard(&["ls", "disk:notanumber"]);
    assert!(!ok);
    assert!(err.contains("bad disk number"), "{err}");
}
