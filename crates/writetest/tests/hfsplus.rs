//! The HFS+ writer under the harness (feature `hfsplus-write`), on copies of
//! the macOS-made fixtures `hfsplus-basic` (safe mode), `hfsplus-journaled`
//! and `hfsx-cs` (journal mode).
//!
//! Budgets per fixture: `ORCHARD_WRITETEST_CASES` sequences (default 200)
//! and `ORCHARD_CRASH_CASES` crash cut points (default 100). DoD:
//! 10,000 and 1,000. `ORCHARD_WRITETEST_SEED` replays a run; failures save
//! a repro JSON to `ORCHARD_REPRO_DIR` (default: temp dir).
//! Saved repros in `crates/writetest/repros/*.json` must pass (regressions).

#![cfg(feature = "hfsplus-write")]

use std::path::Path;

use orchardfs_writetest::prop::{self, env_budget};
use orchardfs_writetest::target::Image;

fn fixture(name: &str) -> Option<Image> {
    let img = Image::fixture(name).unwrap_or_else(|e| panic!("{e}"));
    if img.is_none() {
        eprintln!("note: fixture {name} missing; skipped");
    }
    img
}

fn sequences(name: &str) {
    let Some(img) = fixture(name) else { return };
    let seed = prop::seed();
    let cases = env_budget("ORCHARD_WRITETEST_CASES", 200);
    eprintln!("{name}: {cases} sequences, seed {seed}");
    prop::run_sequences(&img, cases, 48, seed).unwrap_or_else(|e| panic!("{e}"));
}

fn crashes(name: &str) {
    let Some(img) = fixture(name) else { return };
    let seed = prop::seed();
    let cuts = env_budget("ORCHARD_CRASH_CASES", 100);
    eprintln!("{name}: {cuts} crash cuts, seed {seed}");
    let stats = prop::run_crashes(&img, cuts, 10, 24, seed).unwrap_or_else(|e| panic!("{e}"));
    eprintln!("{name}: {stats:?}");
}

#[test]
fn sequences_hfsplus_basic() {
    sequences("hfsplus-basic");
}

#[test]
fn sequences_hfsplus_journaled() {
    sequences("hfsplus-journaled");
}

#[test]
fn sequences_hfsx_cs() {
    sequences("hfsx-cs");
}

#[test]
fn crashes_hfsplus_basic() {
    crashes("hfsplus-basic");
}

#[test]
fn crashes_hfsplus_journaled() {
    crashes("hfsplus-journaled");
}

#[test]
fn crashes_hfsx_cs() {
    crashes("hfsx-cs");
}

#[test]
fn saved_repros_pass() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("repros");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).collect())
        .unwrap_or_default();
    paths.retain(|p| p.extension().is_some_and(|e| e == "json"));
    paths.sort();
    let mut failed = Vec::new();
    for p in paths {
        let r = prop::load_repro(&p).unwrap();
        if r.engine != "hfsplus" {
            continue;
        }
        let Some(img) = fixture(&r.image) else {
            continue;
        };
        match prop::replay(&img, &r) {
            Ok(()) => eprintln!("{}: passes", p.display()),
            Err(f) => failed.push(format!("{}: {}", p.display(), f.message)),
        }
    }
    assert!(
        failed.is_empty(),
        "repros still failing:\n{}",
        failed.join("\n")
    );
}

/// The generator's macro ops reach the hard paths: catalog node splits
/// (many siblings), extents overflow records (fragmented growth), and the
/// volume stays valid after deleting them again.
#[test]
fn macro_ops_reach_btree_splits_and_extents_overflow() {
    use orchardfs_writetest::fsck;
    use orchardfs_writetest::ops::{Op, Sel};
    use orchardfs_writetest::runner::{RunConfig, Session};
    for name in ["hfsplus-basic", "hfsplus-journaled", "hfsx-cs"] {
        let Some(img) = fixture(name) else { continue };
        let root = Sel {
            fresh: false,
            idx: 0,
        };
        let base = fsck::shape(&*img.volume_of(&img.fresh_disk())).unwrap();
        let mut s = Session::start(&img, RunConfig::for_image(&img, false)).unwrap();
        for op in [
            Op::ManySiblings {
                dir: root,
                count: 300,
                seed: 1,
                dirs: false,
            },
            Op::Fragment {
                dir: root,
                rounds: 24,
                chunk: 4096,
                seed: 2,
            },
            Op::Swiss {
                dir: root,
                count: 40,
                big: 512 << 10,
                seed: 3,
            },
        ] {
            s.apply(&op).unwrap_or_else(|f| panic!("{f}"));
        }
        s.exec(orchardfs_writetest::ops::COp::Remount)
            .unwrap_or_else(|f| panic!("{f}"));
        let grown = fsck::shape(&*s.dev).unwrap();
        s.apply(&Op::RemoveMany {
            dir: root,
            every: 1,
        })
        .unwrap_or_else(|f| panic!("{f}"));
        s.finish().unwrap_or_else(|f| panic!("{f}"));
        let shrunk = fsck::shape(&*s.dev).unwrap();
        eprintln!("{name}: base {base:?}\n  grown {grown:?}\n  after removes {shrunk:?}");
        assert!(
            grown.catalog_used_nodes > base.catalog_used_nodes + 10,
            "{name}: no catalog growth"
        );
        assert!(
            grown.overflow_records > base.overflow_records,
            "{name}: no extents overflow records"
        );
        assert!(shrunk.catalog_leaf_records < grown.catalog_leaf_records);
    }
}

/// Enough entries to make the catalog B-tree one level deeper (root split),
/// then remove them all again; every step checked against the model.
#[test]
fn catalog_root_split_and_shrink() {
    use orchardfs_writetest::fsck;
    use orchardfs_writetest::ops::{COp, Op, Sel};
    use orchardfs_writetest::runner::{RunConfig, Session};
    let Some(img) = fixture("hfsplus-journaled") else {
        return;
    };
    let base = fsck::shape(&*img.volume_of(&img.fresh_disk())).unwrap();
    let mut cfg = RunConfig::for_image(&img, false);
    cfg.full_every = 500;
    let mut s = Session::start(&img, cfg).unwrap();
    s.exec(COp::CreateDir {
        dir: vec![],
        name: "wide".into(),
    })
    .unwrap();
    let wide = Sel {
        fresh: true,
        idx: 1,
    };
    for seed in 0..12 {
        s.apply(&Op::ManySiblings {
            dir: wide,
            count: 300,
            seed,
            dirs: seed % 4 == 0,
        })
        .unwrap_or_else(|f| panic!("{f}"));
    }
    s.exec(COp::Remount).unwrap_or_else(|f| panic!("{f}"));
    let grown = fsck::shape(&*s.dev).unwrap();
    s.apply(&Op::RemoveMany {
        dir: wide,
        every: 1,
    })
    .unwrap_or_else(|f| panic!("{f}"));
    s.finish().unwrap_or_else(|f| panic!("{f}"));
    let shrunk = fsck::shape(&*s.dev).unwrap();
    eprintln!(
        "base {base:?}
grown {grown:?}
shrunk {shrunk:?}"
    );
    assert!(
        grown.catalog_depth > base.catalog_depth,
        "catalog depth did not grow"
    );
    assert!(shrunk.catalog_used_nodes < grown.catalog_used_nodes);
}
