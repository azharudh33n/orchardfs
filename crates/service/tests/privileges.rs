//! Mounting still works after the service drops its privileges. Ignored by
//! default (needs WinFsp; mounts a drive letter). Run with:
//!
//! ```text
//! cargo test -p orchardfs-service --test privileges -- --ignored
//! ```
//!
//! Run it elevated to drop a full administrator set; unelevated it drops
//! the few privileges a standard token has. LocalSystem itself cannot be
//! tested here.

#![cfg(windows)]

use std::fs::{self, File};
use std::io;
use std::path::Path;

use orchardfs_service::privileges;
use orchardfs_winmount::{mount, MountOptions};

#[test]
#[ignore = "needs WinFsp and tests/fixtures; mounts a drive letter"]
fn mount_after_dropping_privileges() {
    let removed = privileges::drop_unneeded().expect("drop privileges");
    let left = privileges::current().unwrap();
    eprintln!("removed {removed:?}; left {left:?}");
    assert!(left.iter().all(|p| privileges::keep(p)), "{left:?}");

    let src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/hfsplus-basic.img.gz");
    let img = std::env::temp_dir().join(format!("orchard-priv-{}.img", std::process::id()));
    let mut gz = flate2::read::GzDecoder::new(File::open(&src).unwrap());
    io::copy(&mut gz, &mut File::create(&img).unwrap()).unwrap();

    let device = orchardfs_engine::open_image(&img).unwrap();
    let volumes = orchardfs_engine::open_volumes(device).unwrap();
    let fs = volumes
        .iter()
        .find_map(|v| v.fs.clone())
        .expect("a readable volume");
    let handle = mount(fs, MountOptions::default()).expect("mount without the removed privileges");
    let root = format!("{}:\\", handle.letter());
    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(!names.is_empty(), "root of {root} lists files");
    handle.unmount();
    let _ = fs::remove_file(&img);
}
