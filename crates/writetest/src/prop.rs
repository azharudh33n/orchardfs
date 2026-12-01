//! Proptest drivers, budgets and repro files.

use std::path::{Path, PathBuf};

use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestError, TestRunner};
use serde::{Deserialize, Serialize};

use crate::crash::{self, CrashStats, Cut};
use crate::ops::{self, COp, Op};
use crate::runner::{self, Failure, RunConfig};
use crate::target::{Engine, Image};

/// Number from an environment variable, or `default`. Unoptimized
/// (debug) builds use a tenth of the default so `cargo test --workspace`
/// stays quick; the stated budgets apply to `--release`.
pub fn env_budget(var: &str, default: u32) -> u32 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(if cfg!(debug_assertions) {
            (default / 10).max(5)
        } else {
            default
        })
}

/// Seed from `ORCHARD_WRITETEST_SEED`, or a fresh one (printed on failure).
pub fn seed() -> u64 {
    std::env::var("ORCHARD_WRITETEST_SEED")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            t ^ u64::from(std::process::id()).rotate_left(32)
        })
}

/// A failing case, as saved to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repro {
    pub image: String,
    pub engine: String,
    /// "sequence" or "crash".
    pub kind: String,
    pub seed: u64,
    pub message: String,
    pub trace: Vec<COp>,
    #[serde(default)]
    pub cuts: Vec<Cut>,
}

pub fn engine_name(e: &Engine) -> String {
    match e {
        Engine::HfsPlus => "hfsplus".into(),
        Engine::Reference(o) => format!(
            "reference{}",
            o.bug.map(|b| format!("-{b:?}")).unwrap_or_default()
        ),
    }
}

fn repro_dir() -> PathBuf {
    std::env::var_os("ORCHARD_REPRO_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("orchard-writetest-repros"))
}

/// Save a repro JSON; returns its path.
pub fn save_repro(r: &Repro) -> Option<PathBuf> {
    let dir = repro_dir();
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join(format!(
        "{}-{}-{}-{:016x}.json",
        r.image, r.engine, r.kind, r.seed
    ));
    std::fs::write(&path, serde_json::to_string_pretty(r).ok()?).ok()?;
    Some(path)
}

pub fn load_repro(path: &Path) -> Result<Repro, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn config(cases: u32) -> Config {
    Config {
        cases,
        failure_persistence: None,
        max_shrink_iters: 4000,
        max_shrink_time: if cfg!(debug_assertions) {
            10_000
        } else {
            180_000
        },
        ..Config::default()
    }
}

fn report(f: &Failure, image: &Image, kind: &str, seed: u64) -> String {
    let repro = Repro {
        image: image.name.clone(),
        engine: engine_name(&image.engine),
        kind: kind.into(),
        seed,
        message: f.message.clone(),
        trace: f.trace.clone(),
        cuts: f.cuts.clone(),
    };
    let saved = save_repro(&repro)
        .map(|p| format!("repro saved to {}", p.display()))
        .unwrap_or_else(|| "repro not saved".into());
    format!("{f}\nseed {seed} (ORCHARD_WRITETEST_SEED), {saved}")
}

/// Model-based test: `cases` random sequences on fresh copies of `image`.
pub fn run_sequences(image: &Image, cases: u32, max_len: usize, seed: u64) -> Result<(), String> {
    let mut runner = TestRunner::new_with_rng(config(cases), ops::rng_for(seed));
    let cfg = RunConfig::for_image(image, false);
    let result = runner.run(&ops::sequence(max_len), |seq: Vec<Op>| {
        runner::run_sequence(image, &seq, cfg)
            .map(|_| ())
            .map_err(|f| TestCaseError::fail(f.message))
    });
    match result {
        Ok(()) => Ok(()),
        Err(TestError::Abort(r)) => Err(format!("aborted: {r}")),
        Err(TestError::Fail(_, minimal)) => match runner::run_sequence(image, &minimal, cfg) {
            Err(f) => Err(report(&f, image, "sequence", seed)),
            Ok(_) => Err(format!(
                "failure did not reproduce (flaky?) with seed {seed}"
            )),
        },
    }
}

fn crash_case(
    image: &Image,
    seq: &[Op],
    cuts: &[Cut],
    stats: &mut CrashStats,
) -> Result<(), Failure> {
    let cfg = RunConfig::for_image(image, true);
    let s = runner::run_sequence(image, seq, cfg)?;
    crash::check_cuts(image, &s, cuts, stats).map_err(|m| Failure {
        image: image.name.clone(),
        step: None,
        message: m,
        trace: s.trace.clone(),
        cuts: cuts.to_vec(),
    })
}

/// Crash test: about `cut_cases` cut points spread over sequences of
/// `max_len` ops, `per_seq` cuts each.
pub fn run_crashes(
    image: &Image,
    cut_cases: u32,
    per_seq: usize,
    max_len: usize,
    seed: u64,
) -> Result<CrashStats, String> {
    let sequences = (cut_cases as usize).div_ceil(per_seq.max(1)) as u32;
    let mut runner = TestRunner::new_with_rng(config(sequences), ops::rng_for(seed));
    let stats = std::cell::RefCell::new(CrashStats::default());
    let strategy = (
        ops::sequence(max_len),
        prop::collection::vec(crash::cut(), per_seq),
    );
    let result = runner.run(&strategy, |(seq, cuts)| {
        let mut st = CrashStats::default();
        let r = crash_case(image, &seq, &cuts, &mut st);
        if r.is_ok() {
            let mut all = stats.borrow_mut();
            all.cuts += st.cuts;
            all.journal += st.journal;
            all.clean_flag += st.clean_flag;
            all.fsck += st.fsck;
            all.fsck_unreadable += st.fsck_unreadable;
        }
        r.map_err(|f| TestCaseError::fail(f.message))
    });
    match result {
        Ok(()) => Ok(stats.into_inner()),
        Err(TestError::Abort(r)) => Err(format!("aborted: {r}")),
        Err(TestError::Fail(_, (seq, cuts))) => {
            match crash_case(image, &seq, &cuts, &mut CrashStats::default()) {
                Err(f) => Err(report(&f, image, "crash", seed)),
                Ok(()) => Err(format!(
                    "crash failure did not reproduce (flaky?) with seed {seed}"
                )),
            }
        }
    }
}

/// Replay a saved repro. `Ok` means the bug no longer shows.
pub fn replay(image: &Image, r: &Repro) -> Result<(), Failure> {
    let record = r.kind == "crash";
    let s = runner::run_trace(image, &r.trace, RunConfig::for_image(image, record))?;
    if record {
        crash::check_cuts(image, &s, &r.cuts, &mut CrashStats::default()).map_err(|m| Failure {
            image: image.name.clone(),
            step: None,
            message: m,
            trace: s.trace.clone(),
            cuts: r.cuts.clone(),
        })?;
    }
    Ok(())
}
