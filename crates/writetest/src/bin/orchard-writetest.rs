//! Command line for the write harness (used by `.github/workflows/write-oracle.yml`).
//!
//! ```text
//! orchard-writetest export --image <disk.img[.gz]> --seed <n> --out <dir>
//!                          [--ops <max ops>] [--crash-cuts <n>]
//! orchard-writetest run    --image <disk.img[.gz]> [--cases <n>] [--crash-cases <n>]
//!                          [--ops <max ops>] [--seed <n>]
//! orchard-writetest fsck   --image <disk.img[.gz]> [--dirty]
//! ```
//!
//! `export` exits 1 when the in-process checks fail (files are still
//! written), `run` when a property fails, `fsck` when an invariant fails.

use std::path::PathBuf;
use std::process::ExitCode;

use orchardfs_writetest::{export, fsck, prop, target::Image};

struct Args {
    cmd: String,
    image: Option<PathBuf>,
    out: Option<PathBuf>,
    seed: Option<u64>,
    ops: usize,
    crash_cuts: usize,
    cases: u32,
    crash_cases: u32,
    dirty: bool,
}

fn parse() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().ok_or("missing command (export, run, fsck)")?;
    let mut a = Args {
        cmd,
        image: None,
        out: None,
        seed: None,
        ops: 48,
        crash_cuts: 0,
        cases: 50,
        crash_cases: 0,
        dirty: false,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        let num = |s: String| s.parse::<u64>().map_err(|_| format!("bad number {s:?}"));
        match flag.as_str() {
            "--image" => a.image = Some(val()?.into()),
            "--out" => a.out = Some(val()?.into()),
            "--seed" => a.seed = Some(num(val()?)?),
            "--ops" => a.ops = num(val()?)? as usize,
            "--crash-cuts" => a.crash_cuts = num(val()?)? as usize,
            "--cases" => a.cases = num(val()?)? as u32,
            "--crash-cases" => a.crash_cases = num(val()?)? as u32,
            "--dirty" => a.dirty = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    match real_main() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<bool, String> {
    let a = parse()?;
    let path = a.image.clone().ok_or("--image is required")?;
    let image = Image::hfs_file(&path)?;
    match a.cmd.as_str() {
        "export" => {
            let out = a.out.clone().ok_or("--out is required")?;
            let seed = a.seed.ok_or("--seed is required")?;
            let rep = export::export_case(&image, seed, a.ops, a.crash_cuts, &out)?;
            for f in &rep.files {
                println!("wrote {f}");
            }
            for n in &rep.notes {
                println!("note: {n}");
            }
            for f in &rep.failures {
                eprintln!("FAIL: {f}");
            }
            Ok(rep.failures.is_empty())
        }
        "run" => {
            let seed = a.seed.unwrap_or_else(prop::seed);
            println!("{}: {} sequences, seed {seed}", image.name, a.cases);
            if let Err(e) = prop::run_sequences(&image, a.cases, a.ops, seed) {
                eprintln!("FAIL: {e}");
                return Ok(false);
            }
            if a.crash_cases > 0 {
                match prop::run_crashes(&image, a.crash_cases, 20, a.ops.min(24), seed) {
                    Ok(s) => println!("crash: {s:?}"),
                    Err(e) => {
                        eprintln!("FAIL: {e}");
                        return Ok(false);
                    }
                }
            }
            println!("ok");
            Ok(true)
        }
        "fsck" => {
            let disk = image.fresh_disk();
            let vol = image.volume_of(&disk);
            let want = fsck::Expect {
                require_clean: !a.dirty,
                journaled: image.journaled,
            };
            let problems = fsck::check(&*vol, &want);
            for p in &problems {
                println!("{p}");
            }
            Ok(problems.is_empty())
        }
        other => Err(format!("unknown command {other}")),
    }
}
