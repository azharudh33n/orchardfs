//! Harness self-tests against the reference filesystem (no HFS+ writer
//! needed).
//!
//! * The harness passes on a correct implementation (CI and CS name rules,
//!   commit at sync only or after every op, trees loaded from the fixtures).
//! * Each injected bug ([`Bug`]) is caught (mutation testing of the
//!   harness itself), by the model comparison or by the crash simulator.
//! * The fsck-style checker passes the Apple-made fixtures and catches
//!   corruption planted in copies of them.
//! * Export writes images and manifests; repros round-trip.
//!
//! Budgets: `ORCHARD_WRITETEST_CASES` (default 200 sequences per image) and
//! `ORCHARD_CRASH_CASES` (default 100 cut points per image); a tenth of
//! that in unoptimized builds (see `prop::env_budget`).

use std::sync::Arc;

use orchardfs_vfs::WritableBlockDevice;
use orchardfs_writetest::fsck;
use orchardfs_writetest::model::{Body, Model, Times, ROOT};
use orchardfs_writetest::names::NameRules;
use orchardfs_writetest::prop::{self, env_budget, Repro};
use orchardfs_writetest::reffs::{Bug, RefOptions};
use orchardfs_writetest::target::{Engine, Image};

const GROWTH: u64 = 24 << 20;

fn synthetic(rules: NameRules) -> Model {
    let mut m = Model::new(rules);
    let t = Times::default();
    let dir = |m: &mut Model, p, n: &str| {
        m.insert(
            p,
            n,
            Body::Dir {
                parent: p,
                entries: Default::default(),
            },
            t,
        )
    };
    let docs = dir(&mut m, ROOT, "Docs");
    let deep = dir(&mut m, docs, "deep");
    dir(&mut m, deep, "empty");
    let a = m.insert(
        ROOT,
        "hello.txt",
        Body::File(Arc::new(b"Hello, Orchard!\n".to_vec())),
        t,
    );
    m.insert(
        docs,
        "cafe\u{301}.txt",
        Body::File(Arc::new(vec![7; 9000])),
        t,
    );
    m.insert(docs, "link", Body::Symlink("../hello.txt".into()), t);
    m.insert_link(docs, "hello-hardlink.txt", a);
    for i in 0..40 {
        m.insert(
            deep,
            &format!("f{i:03}"),
            Body::File(Arc::new(vec![i as u8; i * 100])),
            t,
        );
    }
    m
}

fn reference(name: &str, rules: NameRules, opts: RefOptions) -> Image {
    Image::reference(name, synthetic(rules), opts, GROWTH)
}

fn cases() -> u32 {
    env_budget("ORCHARD_WRITETEST_CASES", 200)
}

/// Mutation runs stop at the first failure, so their budget is a ceiling
/// and is not scaled down in debug builds.
fn fixed_budget(var: &str, default: u32) -> u32 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn crash_cases() -> u32 {
    env_budget("ORCHARD_CRASH_CASES", 100)
}

#[test]
fn harness_passes_on_reference_filesystem() {
    let seed = prop::seed();
    for (rules, each) in [
        (NameRules::CaseInsensitive, false),
        (NameRules::CaseSensitive, false),
        (NameRules::CaseInsensitive, true),
    ] {
        let opts = RefOptions {
            bug: None,
            commit_each_op: each,
        };
        let img = reference(&format!("ref-{rules:?}-{each}"), rules, opts);
        prop::run_sequences(&img, cases(), 48, seed).unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn crash_simulator_passes_on_reference_filesystem() {
    let seed = prop::seed();
    for each in [false, true] {
        let opts = RefOptions {
            bug: None,
            commit_each_op: each,
        };
        let img = reference(
            &format!("ref-crash-{each}"),
            NameRules::CaseInsensitive,
            opts,
        );
        let stats =
            prop::run_crashes(&img, crash_cases(), 10, 24, seed).unwrap_or_else(|e| panic!("{e}"));
        eprintln!("{}: {stats:?}", img.name);
        assert!(stats.cuts as u32 >= crash_cases());
    }
}

#[test]
fn harness_passes_on_fixture_trees() {
    // The trees of the macOS-made fixtures (Unicode names, hard links,
    // symlinks, compressed files, 600-entry directory) under the reference
    // filesystem: checks model loading and name rules on real data.
    let seed = prop::seed();
    let mut any = false;
    for name in ["hfsplus-basic", "hfsplus-journaled", "hfsx-cs"] {
        let Some(hfs) = Image::fixture(name).unwrap() else {
            continue;
        };
        any = true;
        let img = Image::reference(
            &format!("ref-of-{name}"),
            hfs.initial.clone(),
            RefOptions::default(),
            GROWTH,
        );
        prop::run_sequences(&img, cases() / 4 + 1, 48, seed).unwrap_or_else(|e| panic!("{e}"));
    }
    if !any {
        eprintln!("note: no fixtures; skipped");
    }
}

fn expect_caught(img: &Image, crash: bool) -> String {
    let seed = prop::seed();
    let r = if crash {
        prop::run_crashes(
            img,
            fixed_budget("ORCHARD_MUTATION_CUTS", 600),
            10,
            24,
            seed,
        )
        .map(|_| ())
    } else {
        prop::run_sequences(img, fixed_budget("ORCHARD_MUTATION_CASES", 400), 48, seed)
    };
    match r {
        Ok(()) => panic!("{}: injected bug was not caught (seed {seed})", img.name),
        Err(e) => e,
    }
}

#[test]
fn every_injected_bug_is_caught() {
    let cases: [(Bug, bool, &str); 7] = [
        (Bug::IgnoreCase, false, ""),
        (Bug::UnsortedReadDir, false, "order"),
        (Bug::TruncateLargeWrites, false, ""),
        (Bug::RemoveNonEmptyDir, false, "NotEmpty"),
        (Bug::LoseHiddenFlag, false, "hidden"),
        (Bug::StaleSync, true, ""),
        (Bug::NoFlushBeforeCommit, true, "crash"),
    ];
    for (bug, crash, needle) in cases {
        let opts = RefOptions {
            bug: Some(bug),
            commit_each_op: false,
        };
        let img = reference(&format!("bug-{bug:?}"), NameRules::CaseInsensitive, opts);
        let msg = expect_caught(&img, crash);
        let steps = msg
            .lines()
            .filter(|l| l.starts_with("  ") && l.contains("\"op\""))
            .count();
        eprintln!(
            "{bug:?}: caught, minimal trace {steps} ops: {}",
            msg.lines().next().unwrap_or("")
        );
        assert!(msg.contains(needle), "{bug:?}: unexpected failure: {msg}");
    }
}

#[test]
fn export_writes_image_and_manifest() {
    let img = reference(
        "ref-export",
        NameRules::CaseInsensitive,
        RefOptions::default(),
    );
    let dir = std::env::temp_dir().join(format!("orchard-writetest-export-{}", std::process::id()));
    let rep = orchardfs_writetest::export::export_case(&img, 7, 32, 3, &dir).unwrap();
    assert!(rep.failures.is_empty(), "{:?}", rep.failures);
    let man: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("ref-export-7.manifest.json")).unwrap())
            .unwrap();
    assert_eq!(man["fs"], "reference");
    let entries = man["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    for e in entries.iter().filter(|e| e["type"] == "file") {
        assert_eq!(e["sha256"].as_str().unwrap().len(), 64);
    }
    for j in 0..3 {
        let must: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("ref-export-7.crash{j}.must.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(must["crash_mode"], "journal");
        assert!(dir.join(format!("ref-export-7.crash{j}.img")).exists());
        assert!(dir
            .join(format!("ref-export-7.crash{j}.recovered.img"))
            .exists());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repros_round_trip_and_replay() {
    let opts = RefOptions {
        bug: Some(Bug::TruncateLargeWrites),
        commit_each_op: false,
    };
    let buggy = reference("ref-repro", NameRules::CaseInsensitive, opts);
    let msg = expect_caught(&buggy, false);
    // The repro file path is in the message.
    let path = msg
        .lines()
        .find_map(|l| l.split("repro saved to ").nth(1))
        .expect("repro saved")
        .trim()
        .to_string();
    let r: Repro = prop::load_repro(std::path::Path::new(&path)).unwrap();
    assert_eq!(r.engine, "reference-TruncateLargeWrites");
    assert!(
        prop::replay(&buggy, &r).is_err(),
        "repro must still fail on the buggy engine"
    );
    let fixed = buggy.with_engine(Engine::Reference(RefOptions::default()));
    prop::replay(&fixed, &r).unwrap_or_else(|f| panic!("repro fails on the correct engine: {f}"));
    let _ = std::fs::remove_file(path);
}

/// Planted corruption in a copy of an Apple-made fixture.
fn corrupt(img: &Image, f: impl Fn(&dyn WritableBlockDevice, u64)) -> Vec<String> {
    let disk = img.fresh_disk();
    let vol = img.volume_of(&disk);
    let mut vh = [0u8; 512];
    vol.read_exact_at(1024, &mut vh).unwrap();
    let bs = u64::from(u32::from_be_bytes(vh[40..44].try_into().unwrap()));
    f(&*vol, bs);
    fsck::check(&*vol, &fsck::Expect::clean(img))
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

#[test]
fn fsck_checker_passes_fixtures_and_catches_corruption() {
    let Some(img) = Image::fixture("hfsplus-journaled").unwrap() else {
        eprintln!("note: no fixtures; skipped");
        return;
    };
    for name in ["hfsplus-basic", "hfsplus-journaled", "hfsx-cs"] {
        if let Some(i) = Image::fixture(name).unwrap() {
            let p = corrupt(&i, |_, _| {});
            assert!(
                p.is_empty(),
                "{name}: Apple-made fixture fails the checker: {p:?}"
            );
        }
    }
    let rd = |v: &dyn WritableBlockDevice, off: u64, n: usize| {
        let mut b = vec![0u8; n];
        v.read_exact_at(off, &mut b).unwrap();
        b
    };
    // freeBlocks off by one.
    let p = corrupt(&img, |v, _| {
        let mut vh = rd(v, 1024, 512);
        let fb = be32(&vh, 48) - 1;
        vh[48..52].copy_from_slice(&fb.to_be_bytes());
        v.write_all_at(1024, &vh).unwrap();
    });
    assert!(p.iter().any(|m| m.contains("freeBlocks")), "{p:?}");
    // Not marked unmounted.
    let p = corrupt(&img, |v, _| {
        let mut vh = rd(v, 1024, 512);
        vh[6] &= !1; // bit 8 of the big-endian attributes
        v.write_all_at(1024, &vh).unwrap();
    });
    assert!(p.iter().any(|m| m.contains("cleanly")), "{p:?}");
    // A stray byte in a free catalog node, and a bitmap bit cleared.
    let p = corrupt(&img, |v, bs| {
        let vh = rd(v, 1024, 512);
        let cat_start = u64::from(be32(&vh, 272 + 16)) * bs;
        let hdr = rd(v, cat_start, 512);
        let node_size = u64::from(u16::from_be_bytes([hdr[14 + 18], hdr[14 + 19]]));
        let total = u64::from(be32(&hdr, 14 + 22));
        v.write_all_at(cat_start + (total - 1) * node_size + 100, &[0x5A])
            .unwrap();
        let alloc_start = u64::from(be32(&vh, 112 + 16)) * bs;
        let mut b = rd(v, alloc_start, 1);
        b[0] &= 0x7F; // block 0: reserved, must be allocated
        v.write_all_at(alloc_start, &b).unwrap();
    });
    assert!(p.iter().any(|m| m.contains("zero-filled")), "{p:?}");
    assert!(p.iter().any(|m| m.contains("free in the bitmap")), "{p:?}");
}
