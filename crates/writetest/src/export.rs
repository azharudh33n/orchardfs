//! Export mode: write images and expected contents for the macOS oracle.
//!
//! For one seed: run the generated sequence (checked against the model in
//! process), unmount, and write
//!
//! * `<case>.img`: the whole disk after the clean unmount;
//! * `<case>.manifest.json`: the model, in the fixture manifest schema
//!   (`tests/fixtures/README.md`) plus optional `hidden_flag`, `created` and
//!   `modified` (Unix seconds) where the model knows them;
//!
//! and for each crash cut `j`:
//!
//! * `<case>.crash<j>.img`: the disk at the cut;
//! * `<case>.crash<j>.must.json`: entries identical in every model state
//!   between the last completed `sync` and the cut (what must survive),
//!   plus `crash_mode` (`journal`, `clean_flag` or `fsck`);
//! * `<case>.crash<j>.recovered.img`: journal mode only, after Orchard's
//!   own recovery (mount writable, unmount).
//!
//! On a mismatch `<case>.failure.json` (a repro) is written as well.

use std::path::Path;
use std::time::UNIX_EPOCH;

use orchardfs_vfs::FileKind;
use serde_json::{json, Value};

use crate::crash::{self, Cut};
use crate::model::{Body, Model};
use crate::ops;
use crate::prop::{engine_name, Repro};
use crate::runner::{self, RunConfig};
use crate::target::Image;
use crate::tree::{self, TreeEntry};

fn unix_secs(t: std::time::SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs_f64().ceil() as i64),
    }
}

fn entry_json(e: &TreeEntry, model: &Model) -> Option<Value> {
    let ty = match e.kind {
        FileKind::File => "file",
        FileKind::Directory => "dir",
        FileKind::Symlink => "symlink",
        FileKind::Other => return None,
    };
    let mut v = json!({ "path": e.path, "type": ty, "inode": e.id });
    let node = &model.nodes[&e.id];
    if let Body::File(d) = &node.body {
        v["size"] = json!(d.len());
        v["sha256"] = json!(tree::hex(&tree::sha256(d)));
        v["nlink"] = json!(node.nlink);
    }
    if let Some(t) = &e.target {
        v["target"] = json!(t);
    }
    if !node.multi_link {
        if let Some(h) = node.hidden_flag {
            v["hidden_flag"] = json!(h);
        }
        if let Some(t) = node.times.created {
            v["created"] = json!(unix_secs(t));
        }
        if let Some(t) = node.times.modified {
            v["modified"] = json!(unix_secs(t));
        }
    }
    Some(v)
}

/// Manifest of the model (fixture schema).
pub fn manifest(image: &Image, case: &str, model: &Model) -> Value {
    let entries: Vec<Value> = model
        .tree(false)
        .iter()
        .filter_map(|e| entry_json(e, model))
        .collect();
    json!({
        "name": case,
        "fs": image.fs_name,
        "case_sensitive": image.rules.case_sensitive(),
        "volume_name": image.label,
        "entries": entries,
    })
}

/// Entries that are the same in every state of `states` (path, type, size,
/// content, target): what must survive a crash.
pub fn must_manifest(image: &Image, case: &str, states: &[Model], mode: crash::CrashMode) -> Value {
    let first = &states[0];
    let trees: Vec<Vec<TreeEntry>> = states.iter().map(|m| m.tree(true)).collect();
    let stable = |e: &TreeEntry| {
        trees[1..].iter().all(|t| {
            t.iter().any(|o| {
                o.path == e.path
                    && o.kind == e.kind
                    && o.size == e.size
                    && o.sha256 == e.sha256
                    && o.target == e.target
            })
        })
    };
    let entries: Vec<Value> = trees[0]
        .iter()
        .filter(|e| stable(e))
        .filter_map(|e| {
            let mut v = entry_json(e, first)?;
            // Link counts and attributes may legitimately differ after repair.
            for k in ["nlink", "hidden_flag", "created", "modified"] {
                v.as_object_mut().unwrap().remove(k);
            }
            Some(v)
        })
        .collect();
    json!({
        "name": case,
        "fs": image.fs_name,
        "case_sensitive": image.rules.case_sensitive(),
        "volume_name": image.label,
        "crash_mode": mode,
        "subset": true,
        "entries": entries,
    })
}

fn write_json(path: &Path, v: &Value) -> Result<(), String> {
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn write_bytes(path: &Path, b: &[u8]) -> Result<(), String> {
    std::fs::write(path, b).map_err(|e| format!("{}: {e}", path.display()))
}

/// Outcome of one exported case.
#[derive(Debug, Default)]
pub struct ExportReport {
    pub files: Vec<String>,
    /// In-process failures (the files are still written).
    pub failures: Vec<String>,
    pub notes: Vec<String>,
}

/// Run seed `seed` on `image` and export the results to `out`.
pub fn export_case(
    image: &Image,
    seed: u64,
    max_len: usize,
    crash_cuts: usize,
    out: &Path,
) -> Result<ExportReport, String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let case = format!("{}-{seed}", image.name);
    let ops = ops::sequence_from_seed(seed, max_len);
    let mut rep = ExportReport::default();
    let session =
        match runner::run_sequence(image, &ops, RunConfig::for_image(image, crash_cuts > 0)) {
            Ok(s) => s,
            Err(f) => {
                let repro = Repro {
                    image: image.name.clone(),
                    engine: engine_name(&image.engine),
                    kind: "sequence".into(),
                    seed,
                    message: f.message.clone(),
                    trace: f.trace.clone(),
                    cuts: Vec::new(),
                };
                let p = out.join(format!("{case}.failure.json"));
                write_json(&p, &serde_json::to_value(&repro).unwrap())?;
                rep.failures.push(f.to_string());
                rep.files.push(p.display().to_string());
                return Ok(rep);
            }
        };
    let img = out.join(format!("{case}.img"));
    write_bytes(&img, &session.disk.to_vec())?;
    let man = out.join(format!("{case}.manifest.json"));
    write_json(&man, &manifest(image, &case, &session.model))?;
    rep.files.push(img.display().to_string());
    rep.files.push(man.display().to_string());
    if crash_cuts == 0 {
        return Ok(rep);
    }
    let events = session.rec.as_ref().unwrap().events();
    let mut x = seed ^ 0xC0FF_EE00_D15C_0000;
    let mut next = move || {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for j in 0..crash_cuts {
        let cut = Cut {
            at: next() as u32,
            strategy: (next() % 3) as u8,
            seed: next(),
        };
        let o = crash::evaluate(image, &session.states, &events, cut);
        let name = format!("{case}.crash{j}");
        if let Some(e) = &o.error {
            rep.failures.push(format!("{name}: {e}"));
            let repro = Repro {
                image: image.name.clone(),
                engine: engine_name(&image.engine),
                kind: "crash".into(),
                seed,
                message: e.clone(),
                trace: session.trace.clone(),
                cuts: vec![cut],
            };
            write_json(
                &out.join(format!("{name}.failure.json")),
                &serde_json::to_value(&repro).unwrap(),
            )?;
        }
        if let Some(n) = &o.note {
            rep.notes.push(format!("{name}: {n}"));
        }
        let p = out.join(format!("{name}.img"));
        write_bytes(&p, &o.disk.to_vec())?;
        rep.files.push(p.display().to_string());
        let must = must_manifest(image, &name, &session.states[o.info.s..=o.info.e], o.mode);
        let p = out.join(format!("{name}.must.json"));
        write_json(&p, &must)?;
        rep.files.push(p.display().to_string());
        if let Some(rec) = &o.recovered {
            let p = out.join(format!("{name}.recovered.img"));
            write_bytes(&p, &rec.to_vec())?;
            rep.files.push(p.display().to_string());
        }
    }
    Ok(rep)
}
