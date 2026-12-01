//! Crash simulator.
//!
//! A [`Session`] run with recording logs every device write and flush, and
//! marks where each operation starts and ends and where a `sync` (or
//! unmount) returned. For a cut point `c` (an index into that log):
//!
//! * writes before the last flush before `c` are on the disk, in order;
//! * writes after that flush and before `c` are in the disk cache: any
//!   subset of their 512-byte sectors, in any order, reached the medium
//!   (three strategies: all in order, none, random subset per sector).
//!
//! The image at the cut is then checked as the Mac would treat it. The mode
//! comes from the crashed volume header (research R1, `org/research/hfs-write.md`):
//!
//! * **Journal** (`lastMountedVersion == 'HFSJ'`, journaled): macOS replays
//!   the journal. Orchard's reader replays it too. The volume must open
//!   without errors and equal the model after some operation between the
//!   last completed `sync` and the cut. Data of in-flight writes may be
//!   torn per sector; each sector must match one of those model states.
//!   Orchard's writer must also recover it (open, unmount) to a clean volume.
//! * **Clean flag** (unmounted bit 8 set, inconsistent bit 14 clear): the
//!   volume claims to be clean, so the same strict check applies.
//! * **Fsck** (any other dirty state: non-journaled volume or journaled
//!   volume in safe mode, `'ORCH'` + bit 14): macOS runs `fsck_hfs -y`,
//!   which is outside this process. Strict checks run at the point right
//!   after the last completed `sync` (it must be exactly that state, and
//!   pass the invariant checker); the raw cut is checked for information
//!   only, and the macOS oracle repairs and compares it. Orchard's writer
//!   must refuse to mount a volume with bit 14 set.

use std::sync::Arc;

use orchardfs_vfs::{BlockDevice, FileKind, Filesystem};
use proptest::prelude::*;
use serde::{Deserialize, Serialize};

use crate::device::{Event, Mark, MemDisk};
use crate::model::Model;
use crate::runner::Session;
use crate::target::{Engine, Image};
use crate::tree::{self, Compare, TreeEntry};

const SECTOR: u64 = 512;

/// One crash point, relative to the event log so it survives shrinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cut {
    /// Position in the log as a fraction of 2^32.
    pub at: u32,
    /// 0: all cached writes landed in order; 1: none; 2: random sectors.
    pub strategy: u8,
    pub seed: u64,
}

pub fn cut() -> impl Strategy<Value = Cut> {
    (any::<u32>(), 0u8..3, any::<u64>()).prop_map(|(at, strategy, seed)| Cut { at, strategy, seed })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashMode {
    Journal,
    CleanFlag,
    Fsck,
}

/// Where a cut falls in the operation sequence.
#[derive(Debug, Clone, Copy)]
pub struct CutInfo {
    pub pos: usize,
    /// First model state that must be present (after the last `sync`).
    pub s: usize,
    /// Last possible model state (every op started before the cut done).
    pub e: usize,
}

pub fn locate(events: &[Event], at: u32) -> usize {
    ((u64::from(at) * (events.len() as u64 + 1)) >> 32) as usize
}

pub fn analyze(events: &[Event], pos: usize) -> CutInfo {
    let mut s = 0;
    let mut e = 0;
    for ev in &events[..pos] {
        match ev {
            Event::Mark(Mark::Durable(i)) => s = i + 1,
            Event::Mark(Mark::OpStart(_)) => e += 1,
            _ => {}
        }
    }
    CutInfo {
        pos,
        s,
        e: e.max(s),
    }
}

/// Position right after the last durable mark before `pos`.
pub fn last_durable(events: &[Event], pos: usize) -> usize {
    events[..pos]
        .iter()
        .rposition(|e| matches!(e, Event::Mark(Mark::Durable(_))))
        .map_or(0, |p| p + 1)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// The disk as it would be after a crash at `pos`.
pub fn materialize(
    image: &Image,
    events: &[Event],
    pos: usize,
    strategy: u8,
    seed: u64,
) -> Arc<MemDisk> {
    let disk = image.fresh_disk();
    let vol = image.volume_of(&disk);
    let stable = events[..pos]
        .iter()
        .rposition(|e| matches!(e, Event::Flush))
        .map_or(0, |p| p + 1);
    for e in &events[..stable] {
        if let Event::Write { offset, data } = e {
            vol.write_all_at(*offset, data)
                .expect("recorded write fits");
        }
    }
    let cached: Vec<(u64, &[u8])> = events[stable..pos]
        .iter()
        .filter_map(|e| match e {
            Event::Write { offset, data } => Some((*offset, &data[..])),
            _ => None,
        })
        .collect();
    match strategy % 3 {
        0 => {
            for (off, d) in cached {
                vol.write_all_at(off, d).unwrap();
            }
        }
        1 => {}
        _ => {
            // Per sector: a random subset of the cached pieces, random order.
            let mut by_sector: std::collections::BTreeMap<u64, Vec<(u64, &[u8])>> =
                Default::default();
            for (off, d) in cached {
                let mut p = 0usize;
                while p < d.len() {
                    let at = off + p as u64;
                    let sector = at / SECTOR;
                    let n = ((sector + 1) * SECTOR - at).min((d.len() - p) as u64) as usize;
                    by_sector
                        .entry(sector)
                        .or_default()
                        .push((at, &d[p..p + n]));
                    p += n;
                }
            }
            let mut rng = Rng(seed);
            for (_, mut pieces) in by_sector {
                for i in (1..pieces.len()).rev() {
                    let j = (rng.next() % (i as u64 + 1)) as usize;
                    pieces.swap(i, j);
                }
                for (at, d) in pieces {
                    if rng.next() & 1 == 1 {
                        vol.write_all_at(at, d).unwrap();
                    }
                }
            }
        }
    }
    disk
}

/// Volume header fields that decide how macOS treats a crashed volume.
#[derive(Debug, Clone, Copy)]
pub struct HeaderState {
    pub attributes: u32,
    pub last_mounted: [u8; 4],
}

pub const ATTR_UNMOUNTED: u32 = 1 << 8;
pub const ATTR_JOURNALED: u32 = 1 << 13;
pub const ATTR_INCONSISTENT: u32 = 1 << 14;

pub fn header_state(vol: &dyn BlockDevice) -> Option<HeaderState> {
    let mut b = [0u8; 12];
    vol.read_exact_at(1024, &mut b).ok()?;
    Some(HeaderState {
        attributes: u32::from_be_bytes(b[4..8].try_into().unwrap()),
        last_mounted: b[8..12].try_into().unwrap(),
    })
}

pub fn crash_mode(image: &Image, vol: &dyn BlockDevice) -> CrashMode {
    if matches!(image.engine, Engine::Reference(_)) {
        return CrashMode::Journal;
    }
    match header_state(vol) {
        Some(h) if h.attributes & ATTR_JOURNALED != 0 && &h.last_mounted == b"HFSJ" => {
            CrashMode::Journal
        }
        Some(h) if h.attributes & ATTR_UNMOUNTED != 0 && h.attributes & ATTR_INCONSISTENT == 0 => {
            CrashMode::CleanFlag
        }
        _ => CrashMode::Fsck,
    }
}

fn split(path: &str) -> Vec<String> {
    path.split('/').map(str::to_string).collect()
}

/// Every file sector must hold bytes of one model state in `s..=e`.
fn content_matches(
    fs: &dyn Filesystem,
    got: &[TreeEntry],
    states: &[Model],
    info: CutInfo,
    k: usize,
) -> Result<(), String> {
    for entry in got.iter().filter(|g| g.kind == FileKind::File) {
        let ino = states[k]
            .resolve(&split(&entry.path))
            .ok_or_else(|| format!("{:?} not in model state {k}", entry.path))?;
        if states[k].content(ino).map(|d| tree::sha256(d)) == entry.sha256 {
            continue;
        }
        let bytes = tree::read_all(fs, entry.id, entry.size)?;
        let versions: Vec<&Arc<Vec<u8>>> = (info.s..=info.e)
            .filter_map(|j| states[j].content(ino))
            .collect();
        let mut a = 0usize;
        while a < bytes.len() {
            let b = (a + SECTOR as usize).min(bytes.len());
            let ok = versions
                .iter()
                .any(|v| (a..b).all(|x| v.get(x).copied().unwrap_or(0) == bytes[x]));
            if !ok {
                return Err(format!(
                    "{:?}: bytes {a}..{b} match no model state between the last sync and the crash",
                    entry.path
                ));
            }
            a = b;
        }
    }
    Ok(())
}

/// Open the volume of `disk` like Orchard does and check it is a model state
/// in `s..=e`. Returns the matching state index.
pub fn check_state(
    image: &Image,
    disk: &Arc<MemDisk>,
    states: &[Model],
    info: CutInfo,
) -> Result<usize, String> {
    let vol: Arc<dyn BlockDevice> = image.volume_of(disk);
    let (fs, _warnings) = image
        .open_ro(vol)
        .map_err(|e| format!("crashed volume does not open: {e}"))?;
    let got = tree::volume_tree(&*fs, image.rules, true)
        .map_err(|e| format!("crashed volume unreadable: {e}"))?;
    let how = Compare {
        content: false,
        attributes: false,
        link_groups: true,
    };
    let mut content_err = None;
    for k in info.s..=info.e {
        if tree::diff(&states[k].tree(false), &got, how, 1).is_empty() {
            match content_matches(&*fs, &got, states, info, k) {
                Ok(()) => return Ok(k),
                Err(e) => content_err = Some(e),
            }
        }
    }
    if let Some(e) = content_err {
        return Err(e);
    }
    let first = tree::diff(&states[info.s].tree(false), &got, how, 6);
    let last = tree::diff(&states[info.e].tree(false), &got, how, 6);
    Err(format!(
        "crashed volume matches no model state {}..={}; vs state {}: {}; vs state {}: {}",
        info.s,
        info.e,
        info.s,
        first.join("; "),
        info.e,
        last.join("; ")
    ))
}

/// Result of one cut.
pub struct CutOutcome {
    pub info: CutInfo,
    pub mode: CrashMode,
    /// The disk at the raw cut.
    pub disk: Arc<MemDisk>,
    /// After Orchard's own recovery (journal mode).
    pub recovered: Option<Arc<MemDisk>>,
    /// A failed gating check.
    pub error: Option<String>,
    /// A failed informative check (fsck mode raw cut).
    pub note: Option<String>,
}

/// Evaluate one cut of a recorded session.
pub fn evaluate(image: &Image, states: &[Model], events: &[Event], cut: Cut) -> CutOutcome {
    let pos = locate(events, cut.at);
    let info = analyze(events, pos);
    let disk = materialize(image, events, pos, cut.strategy, cut.seed);
    let vol = image.volume_of(&disk);
    let mode = crash_mode(image, &*vol);
    let mut out = CutOutcome {
        info,
        mode,
        disk: disk.clone(),
        recovered: None,
        error: None,
        note: None,
    };
    let at = |m: String| {
        format!(
            "cut at event {pos}/{} ({mode:?}, strategy {}): {m}",
            events.len(),
            cut.strategy
        )
    };
    match mode {
        CrashMode::Journal | CrashMode::CleanFlag => {
            let k = match check_state(image, &disk, states, info) {
                Ok(k) => k,
                Err(m) => {
                    out.error = Some(at(m));
                    return out;
                }
            };
            if mode == CrashMode::Journal {
                match recover(image, &disk, states, k) {
                    Ok(r) => out.recovered = Some(r),
                    Err(m) => out.error = Some(at(format!("Orchard recovery: {m}"))),
                }
            }
        }
        CrashMode::Fsck => {
            if let Err(m) = check_state(image, &disk, states, info) {
                out.note = Some(at(m));
            }
            let mounted_anyway = h_inconsistent(&*vol)
                && image
                    .open_rw(image.volume_of(&Arc::new(disk.fork())))
                    .is_ok();
            if mounted_anyway {
                out.error = Some(at(
                    "writer mounted a volume marked inconsistent (bit 14)".into()
                ));
                return out;
            }
            // Strict check at the last completed sync.
            let dpos = last_durable(events, pos);
            let dinfo = analyze(events, dpos);
            let ddisk = materialize(image, events, dpos, cut.strategy, cut.seed);
            if let Err(m) = check_state(image, &ddisk, states, dinfo) {
                out.error = Some(format!("state at the last sync (event {dpos}): {m}"));
                return out;
            }
            if image.is_hfs() {
                let p = crate::fsck::check(
                    &*image.volume_of(&ddisk),
                    &crate::fsck::Expect::synced(image),
                );
                if !p.is_empty() {
                    out.error = Some(format!(
                        "fsck invariants at the last sync (event {dpos}): {}",
                        p.join("; ")
                    ));
                }
            }
        }
    }
    out
}

fn h_inconsistent(vol: &dyn BlockDevice) -> bool {
    header_state(vol).is_some_and(|h| h.attributes & ATTR_INCONSISTENT != 0)
}

/// Orchard's recovery path: mount writable (replays the journal), unmount.
/// The result must be clean, pass the invariants and still be state `k`.
fn recover(
    image: &Image,
    disk: &Arc<MemDisk>,
    states: &[Model],
    k: usize,
) -> Result<Arc<MemDisk>, String> {
    let copy = Arc::new(disk.fork());
    let vol = image.volume_of(&copy);
    let fs = image
        .open_rw(vol.clone())
        .map_err(|e| format!("mount failed: {e}"))?;
    fs.unmount().map_err(|e| format!("unmount failed: {e}"))?;
    drop(fs);
    let ro: Arc<dyn BlockDevice> = vol.clone();
    let (rfs, warnings) = image
        .open_ro(ro)
        .map_err(|e| format!("reopen failed: {e}"))?;
    if !warnings.is_empty() {
        return Err(format!(
            "warnings after recovery and clean unmount: {warnings:?}"
        ));
    }
    let got = tree::volume_tree(&*rfs, image.rules, true)?;
    let how = Compare {
        content: false,
        attributes: false,
        link_groups: true,
    };
    let d = tree::diff(&states[k].tree(false), &got, how, 6);
    if !d.is_empty() {
        return Err(format!(
            "recovered tree is not the replayed state {k}: {}",
            d.join("; ")
        ));
    }
    if image.is_hfs() {
        let p = crate::fsck::check(&*vol, &crate::fsck::Expect::clean(image));
        if !p.is_empty() {
            return Err(format!("fsck invariants after recovery: {}", p.join("; ")));
        }
    }
    Ok(copy)
}

/// Counters for a crash run.
#[derive(Debug, Default, Clone, Copy)]
pub struct CrashStats {
    pub cuts: usize,
    pub journal: usize,
    pub clean_flag: usize,
    pub fsck: usize,
    /// Fsck-mode raw cuts Orchard could not read as a model state.
    pub fsck_unreadable: usize,
}

/// Check all `cuts` of a finished recorded session.
pub fn check_cuts(
    image: &Image,
    session: &Session,
    cuts: &[Cut],
    stats: &mut CrashStats,
) -> Result<(), String> {
    let events = session.rec.as_ref().expect("recorded session").events();
    for &c in cuts {
        let o = evaluate(image, &session.states, &events, c);
        stats.cuts += 1;
        match o.mode {
            CrashMode::Journal => stats.journal += 1,
            CrashMode::CleanFlag => stats.clean_flag += 1,
            CrashMode::Fsck => stats.fsck += 1,
        }
        if o.note.is_some() {
            stats.fsck_unreadable += 1;
        }
        if let Some(e) = o.error {
            return Err(e);
        }
    }
    Ok(())
}
