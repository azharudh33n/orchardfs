//! Operations: abstract ops (what proptest generates and shrinks) and
//! concrete ops (paths and names, what the runner sends and repros store).
//!
//! Abstract ops pick their targets with selectors resolved against the
//! model *when they run*, so every subsequence of a sequence is still a
//! valid sequence. That keeps proptest shrinking effective.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proptest::prelude::*;
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::model::{Body, Ino, Model};

/// Names that stress TN1150 normalization, case folding and the `:` swap.
/// Pairs that are one name on HFS+ sit next to each other.
pub const TRICKY_NAMES: &[&str] = &[
    "caf\u{e9}",
    "cafe\u{301}",
    "CAF\u{c9}",
    "\u{c5}ngstr\u{f6}m",
    "A\u{30a}ngstro\u{308}m",
    "\u{212b}",
    "\u{2126}hm",
    "\u{3a9}hm",
    "\u{d55c}\u{ad6d}\u{c5b4}",
    "\u{65e5}\u{672c}\u{8a9e}",
    "\u{1f600}",
    "\u{1f469}\u{200d}\u{1f4bb}",
    "\u{1f469}\u{1f4bb}",
    "a:b",
    "12:30 notes",
    "README",
    "readme",
    "ReadMe.TXT",
    "\u{3a3}\u{391}\u{3a3}",
    "\u{3c3}\u{3b1}\u{3c2}",
    "stra\u{df}e",
    "STRASSE",
    "\u{130}stanbul",
    "i\u{307}stanbul",
    "a\u{200c}b",
    "ab",
    "\u{feff}bom",
    "\u{fb01}le",
    "file",
    "\u{ff21}",
    "A",
    "a",
    "trailing.",
    "trailing ",
    ".hidden",
    "..dots",
    "name with spaces & (parens)",
    "a\u{301}\u{323}",
    "a\u{323}\u{301}",
    "\u{1e0d}\u{307}",
    "\u{928}\u{92e}\u{938}\u{94d}\u{924}\u{947}",
    "\u{645}\u{631}\u{62d}\u{628}\u{627}",
    "#%&{}~",
    "semi;colon",
    "quote'\"",
    "back\\slash",
    "star*?",
    "<angle>|pipe",
    "tab\tname",
];

#[derive(Debug, Clone, Copy)]
pub struct Sel {
    /// Prefer entries the sequence created.
    pub fresh: bool,
    pub idx: u32,
}

#[derive(Debug, Clone)]
pub enum NameGen {
    Pool {
        idx: u16,
        suffix: Option<u16>,
    },
    Ascii {
        seed: u32,
        len: u8,
    },
    /// `units` UTF-16 units as sent (NFC); style 0 ASCII, 1 with `é`
    /// (decomposes to 2 units), 2 with emoji (surrogate pairs).
    Long {
        units: u16,
        seed: u32,
        style: u8,
    },
    Invalid(u8),
}

#[derive(Debug, Clone, Copy)]
pub enum Variant {
    Exact,
    Upper,
    Lower,
    Nfc,
    Nfd,
}

#[derive(Debug, Clone)]
pub enum NameRef {
    /// A name present in the directory, respelled.
    Existing {
        idx: u32,
        variant: Variant,
    },
    New(NameGen),
}

#[derive(Debug, Clone)]
pub enum RenameTo {
    /// Same directory, the source name respelled (case-only rename).
    Respell(Variant),
    Other {
        dir: Option<Sel>,
        name: NameRef,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum Off {
    Start,
    Append,
    /// Fraction of the size, in 1/65536.
    Inside(u16),
    /// Past the end by this many bytes (the gap reads as zeros).
    Beyond(u32),
}

#[derive(Debug, Clone, Copy)]
pub enum Len {
    Small(u16),
    Blocks { blocks: u8, delta: i8 },
    Large(u32),
}

#[derive(Debug, Clone)]
pub enum Op {
    CreateFile {
        dir: Sel,
        name: NameGen,
    },
    CreateDir {
        dir: Sel,
        name: NameGen,
    },
    Write {
        file: Sel,
        off: Off,
        len: Len,
        seed: u32,
    },
    WriteDir {
        dir: Sel,
    },
    SetLen {
        file: Sel,
        len: Off,
    },
    Remove {
        dir: Sel,
        name: NameRef,
    },
    Rename {
        dir: Sel,
        name: NameRef,
        to: RenameTo,
        replace: bool,
    },
    SetAttrs {
        node: Sel,
        created: Option<u32>,
        modified: Option<u32>,
        accessed: Option<u32>,
        hidden: Option<bool>,
    },
    Lookup {
        dir: Sel,
        name: NameRef,
    },
    Sync,
    Remount,
    /// Many entries in one directory (catalog B-tree node splits).
    ManySiblings {
        dir: Sel,
        count: u16,
        seed: u32,
        dirs: bool,
    },
    /// Remove every `every`-th entry of a directory (node merges, frees).
    RemoveMany {
        dir: Sel,
        every: u8,
    },
    /// Grow two files in turns: many extents, extents-overflow records.
    Fragment {
        dir: Sel,
        rounds: u8,
        chunk: u32,
        seed: u32,
    },
    /// Fill a directory with one-block files, delete every other one, then
    /// write a big file into the holes.
    Swiss {
        dir: Sel,
        count: u8,
        big: u32,
        seed: u32,
    },
}

/// A resolved operation: paths are lists of stored names from the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum COp {
    CreateFile {
        dir: Vec<String>,
        name: String,
    },
    CreateDir {
        dir: Vec<String>,
        name: String,
    },
    Write {
        path: Vec<String>,
        offset: u64,
        len: u64,
        seed: u32,
    },
    SetLen {
        path: Vec<String>,
        len: u64,
    },
    Remove {
        dir: Vec<String>,
        name: String,
    },
    Rename {
        dir: Vec<String>,
        name: String,
        to_dir: Vec<String>,
        to_name: String,
        replace: bool,
    },
    /// Times in Unix seconds.
    SetAttrs {
        path: Vec<String>,
        created: Option<i64>,
        modified: Option<i64>,
        accessed: Option<i64>,
        hidden: Option<bool>,
    },
    Lookup {
        dir: Vec<String>,
        name: String,
    },
    Sync,
    /// Unmount, check, mount again.
    Remount,
    /// Final unmount (only as the last op of a trace).
    Unmount,
}

/// Seconds from 1904-01-01 (HFS epoch) to 1970-01-01.
pub const HFS_EPOCH_OFFSET: i64 = 2_082_844_800;

pub fn unix_time(secs: i64) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs())
    }
}

/// Deterministic file data for a write.
pub fn data(seed: u32, len: u64) -> Vec<u8> {
    let mut x = u64::from(seed) ^ 0x9E37_79B9_7F4A_7C15 ^ len.rotate_left(17);
    let mut out = Vec::with_capacity(len as usize);
    while (out.len() as u64) < len {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let take = (len as usize - out.len()).min(8);
        out.extend_from_slice(&z.to_le_bytes()[..take]);
    }
    out
}

// ----- strategies -----------------------------------------------------------

fn sel() -> impl Strategy<Value = Sel> {
    (prop::bool::weighted(0.6), any::<u32>()).prop_map(|(fresh, idx)| Sel { fresh, idx })
}

fn name_gen() -> impl Strategy<Value = NameGen> {
    Union::new_weighted(vec![
        (
            10,
            (any::<u16>(), prop::option::weighted(0.6, 0u16..400))
                .prop_map(|(idx, suffix)| NameGen::Pool { idx, suffix })
                .boxed(),
        ),
        (
            6,
            (any::<u32>(), 1u8..=40)
                .prop_map(|(seed, len)| NameGen::Ascii { seed, len })
                .boxed(),
        ),
        (
            2,
            (150u16..=262, any::<u32>(), 0u8..3)
                .prop_map(|(units, seed, style)| NameGen::Long { units, seed, style })
                .boxed(),
        ),
        (1, (0u8..5).prop_map(NameGen::Invalid).boxed()),
    ])
}

fn variant() -> impl Strategy<Value = Variant> {
    prop_oneof![
        4 => Just(Variant::Exact),
        1 => Just(Variant::Upper),
        1 => Just(Variant::Lower),
        1 => Just(Variant::Nfc),
        1 => Just(Variant::Nfd),
    ]
}

fn name_ref() -> impl Strategy<Value = NameRef> {
    prop_oneof![
        3 => (any::<u32>(), variant()).prop_map(|(idx, variant)| NameRef::Existing { idx, variant }),
        1 => name_gen().prop_map(NameRef::New),
    ]
}

fn off() -> impl Strategy<Value = Off> {
    prop_oneof![
        3 => Just(Off::Start),
        8 => Just(Off::Append),
        6 => any::<u16>().prop_map(Off::Inside),
        3 => (1u32..3 << 20).prop_map(Off::Beyond),
    ]
}

fn len() -> impl Strategy<Value = Len> {
    prop_oneof![
        5 => (1u16..=600).prop_map(Len::Small),
        3 => (1u8..=4, -1i8..=1).prop_map(|(blocks, delta)| Len::Blocks { blocks, delta }),
        2 => ((64u32 << 10)..=(2 << 20)).prop_map(Len::Large),
    ]
}

fn hfs_time() -> impl Strategy<Value = Option<u32>> {
    prop::option::weighted(
        0.5,
        prop_oneof![
            1 => 1u32..=u32::MAX,
            2 => 3_600_000_000u32..3_900_000_000,
        ],
    )
}

/// One abstract operation.
pub fn op() -> impl Strategy<Value = Op> {
    let rename_to = prop_oneof![
        1 => variant().prop_map(RenameTo::Respell),
        4 => (prop::option::weighted(0.5, sel()), name_ref())
            .prop_map(|(dir, name)| RenameTo::Other { dir, name }),
    ];
    Union::new_weighted(vec![
        (
            14,
            (sel(), name_gen())
                .prop_map(|(dir, name)| Op::CreateFile { dir, name })
                .boxed(),
        ),
        (
            6,
            (sel(), name_gen())
                .prop_map(|(dir, name)| Op::CreateDir { dir, name })
                .boxed(),
        ),
        (
            18,
            (sel(), off(), len(), any::<u32>())
                .prop_map(|(file, off, len, seed)| Op::Write {
                    file,
                    off,
                    len,
                    seed,
                })
                .boxed(),
        ),
        (1, sel().prop_map(|dir| Op::WriteDir { dir }).boxed()),
        (
            6,
            (sel(), off())
                .prop_map(|(file, len)| Op::SetLen { file, len })
                .boxed(),
        ),
        (
            9,
            (sel(), name_ref())
                .prop_map(|(dir, name)| Op::Remove { dir, name })
                .boxed(),
        ),
        (
            12,
            (sel(), name_ref(), rename_to, prop::bool::weighted(0.4))
                .prop_map(|(dir, name, to, replace)| Op::Rename {
                    dir,
                    name,
                    to,
                    replace,
                })
                .boxed(),
        ),
        (
            4,
            (
                sel(),
                hfs_time(),
                hfs_time(),
                hfs_time(),
                prop::option::of(any::<bool>()),
            )
                .prop_map(|(node, created, modified, accessed, hidden)| Op::SetAttrs {
                    node,
                    created,
                    modified,
                    accessed,
                    hidden,
                })
                .boxed(),
        ),
        (
            6,
            (sel(), name_ref())
                .prop_map(|(dir, name)| Op::Lookup { dir, name })
                .boxed(),
        ),
        (4, Just(Op::Sync).boxed()),
        (1, Just(Op::Remount).boxed()),
        (
            2,
            (sel(), 20u16..=300, any::<u32>(), prop::bool::weighted(0.2))
                .prop_map(|(dir, count, seed, dirs)| Op::ManySiblings {
                    dir,
                    count,
                    seed,
                    dirs,
                })
                .boxed(),
        ),
        (
            2,
            (sel(), 1u8..=3)
                .prop_map(|(dir, every)| Op::RemoveMany { dir, every })
                .boxed(),
        ),
        (
            2,
            (sel(), 9u8..=24, 1u32..=12_288, any::<u32>())
                .prop_map(|(dir, rounds, chunk, seed)| Op::Fragment {
                    dir,
                    rounds,
                    chunk,
                    seed,
                })
                .boxed(),
        ),
        (
            1,
            (sel(), 8u8..=48, (64u32 << 10)..=(1 << 20), any::<u32>())
                .prop_map(|(dir, count, big, seed)| Op::Swiss {
                    dir,
                    count,
                    big,
                    seed,
                })
                .boxed(),
        ),
    ])
}

pub fn sequence(max_len: usize) -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(op(), 1..=max_len.max(1))
}

/// The sequence proptest generates for `seed` (export mode, no shrinking).
pub fn sequence_from_seed(seed: u64, max_len: usize) -> Vec<Op> {
    let mut runner = TestRunner::new_with_rng(Config::default(), rng_for(seed));
    sequence(max_len)
        .new_tree(&mut runner)
        .expect("sequence strategy never rejects")
        .current()
}

pub fn rng_for(seed: u64) -> TestRng {
    let mut bytes = [0u8; 32];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(
            &(seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes(),
        );
    }
    TestRng::from_seed(RngAlgorithm::ChaCha, &bytes)
}

// ----- resolution -----------------------------------------------------------

type Entry = (Vec<String>, Ino);

/// The model's entries, grouped for selectors.
struct View {
    dirs: Vec<Entry>,
    fresh_dirs: Vec<Entry>,
    files: Vec<Entry>,
    fresh_files: Vec<Entry>,
    all: Vec<Entry>,
    fresh_all: Vec<Entry>,
}

impl View {
    fn new(m: &Model) -> Self {
        let root = (Vec::new(), crate::model::ROOT);
        let mut v = View {
            dirs: vec![root.clone()],
            fresh_dirs: vec![root],
            files: Vec::new(),
            fresh_files: Vec::new(),
            all: Vec::new(),
            fresh_all: Vec::new(),
        };
        for (path, ino) in m.walk() {
            let n = &m.nodes[&ino];
            let e = (path, ino);
            match n.body {
                Body::Dir { .. } => {
                    if n.fresh {
                        v.fresh_dirs.push(e.clone());
                    }
                    v.dirs.push(e.clone());
                }
                Body::File(_) => {
                    if n.fresh {
                        v.fresh_files.push(e.clone());
                    }
                    v.files.push(e.clone());
                }
                _ => {}
            }
            if n.fresh {
                v.fresh_all.push(e.clone());
            }
            v.all.push(e);
        }
        v
    }
}

fn pick<'a>(all: &'a [Entry], fresh: &'a [Entry], s: Sel) -> Option<&'a Entry> {
    let list = if s.fresh && !fresh.is_empty() {
        fresh
    } else {
        all
    };
    if list.is_empty() {
        None
    } else {
        Some(&list[s.idx as usize % list.len()])
    }
}

fn respell(name: &str, v: Variant) -> String {
    match v {
        Variant::Exact => name.to_string(),
        Variant::Upper => name.to_uppercase(),
        Variant::Lower => name.to_lowercase(),
        Variant::Nfc => name.nfc().collect(),
        Variant::Nfd => name.nfd().collect(),
    }
}

fn small_rng(seed: u32) -> impl FnMut() -> u32 {
    let mut x = u64::from(seed) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 16) as u32
    }
}

pub fn gen_name(g: &NameGen) -> String {
    match g {
        NameGen::Pool { idx, suffix } => {
            let base = TRICKY_NAMES[*idx as usize % TRICKY_NAMES.len()];
            match suffix {
                Some(n) => format!("{base}-{n}"),
                None => base.to_string(),
            }
        }
        NameGen::Ascii { seed, len } => {
            const CHARS: &[u8] =
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-";
            let mut r = small_rng(*seed);
            let mut s: String = (0..*len)
                .map(|_| CHARS[r() as usize % CHARS.len()] as char)
                .collect();
            if s == "." || s == ".." {
                s.push('x');
            }
            s
        }
        NameGen::Long { units, seed, style } => {
            let mut r = small_rng(*seed);
            let mut s = String::new();
            let mut n = 0u16;
            while n < *units {
                let c = match (style, r() % 4) {
                    (1, 0) => '\u{e9}',
                    (2, 0) if n + 2 <= *units => '\u{1f34e}',
                    _ => char::from(b'a' + (r() % 26) as u8),
                };
                n += c.len_utf16() as u16;
                s.push(c);
            }
            s
        }
        NameGen::Invalid(k) => match k % 5 {
            0 => String::new(),
            1 => "a/b".to_string(),
            2 => "/".to_string(),
            3 => ".".to_string(),
            _ => "..".to_string(),
        },
    }
}

fn name_in(m: &Model, dir: Ino, r: &NameRef) -> String {
    match r {
        NameRef::Existing { idx, variant } => {
            let list = m.list(dir);
            if list.is_empty() {
                gen_name(&NameGen::Pool {
                    idx: *idx as u16,
                    suffix: None,
                })
            } else {
                respell(&list[*idx as usize % list.len()].name, *variant)
            }
        }
        NameRef::New(g) => gen_name(g),
    }
}

fn unix(hfs: Option<u32>) -> Option<i64> {
    hfs.map(|s| i64::from(s) - HFS_EPOCH_OFFSET)
}

/// Turn an abstract op into concrete ops against the current model. Ops
/// that expand to many steps (`ManySiblings`, `Fragment`, ...) return all of
/// them; sizes are fitted later by [`fit`].
pub fn resolve(op: &Op, m: &Model) -> Vec<COp> {
    let v = View::new(m);
    let dir_of = |s: Sel| {
        pick(&v.dirs, &v.fresh_dirs, s)
            .cloned()
            .expect("root exists")
    };
    match op {
        Op::CreateFile { dir, name } | Op::CreateDir { dir, name } => {
            let (path, _) = dir_of(*dir);
            let name = gen_name(name);
            vec![if matches!(op, Op::CreateFile { .. }) {
                COp::CreateFile { dir: path, name }
            } else {
                COp::CreateDir { dir: path, name }
            }]
        }
        Op::Write {
            file,
            off,
            len,
            seed,
        } => {
            let Some((path, ino)) = pick(&v.files, &v.fresh_files, *file) else {
                return Vec::new();
            };
            let size = m.content(*ino).map_or(0, |d| d.len() as u64);
            let offset = match *off {
                Off::Start => 0,
                Off::Append => size,
                Off::Inside(f) => size * u64::from(f) / 65536,
                Off::Beyond(g) => size + u64::from(g),
            };
            let len = match *len {
                Len::Small(n) => u64::from(n),
                Len::Blocks { blocks, delta } => {
                    (i64::from(blocks) * 4096 + i64::from(delta)) as u64
                }
                Len::Large(n) => u64::from(n),
            };
            vec![COp::Write {
                path: path.clone(),
                offset,
                len: len.max(1),
                seed: *seed,
            }]
        }
        Op::WriteDir { dir } => {
            let (path, _) = dir_of(*dir);
            if path.is_empty() {
                return Vec::new();
            }
            vec![COp::Write {
                path,
                offset: 0,
                len: 10,
                seed: 1,
            }]
        }
        Op::SetLen { file, len } => {
            let Some((path, ino)) = pick(&v.files, &v.fresh_files, *file) else {
                return Vec::new();
            };
            let size = m.content(*ino).map_or(0, |d| d.len() as u64);
            let len = match *len {
                Off::Start => 0,
                Off::Append => size,
                Off::Inside(f) => size * u64::from(f) / 65536,
                Off::Beyond(g) => size + u64::from(g),
            };
            vec![COp::SetLen {
                path: path.clone(),
                len,
            }]
        }
        Op::Remove { dir, name } => {
            let (path, ino) = dir_of(*dir);
            vec![COp::Remove {
                name: name_in(m, ino, name),
                dir: path,
            }]
        }
        Op::Lookup { dir, name } => {
            let (path, ino) = dir_of(*dir);
            vec![COp::Lookup {
                name: name_in(m, ino, name),
                dir: path,
            }]
        }
        Op::Rename {
            dir,
            name,
            to,
            replace,
        } => {
            let (path, ino) = dir_of(*dir);
            let src = name_in(m, ino, name);
            let (to_dir, to_name) = match to {
                RenameTo::Respell(variant) => (path.clone(), respell(&src, *variant)),
                RenameTo::Other {
                    dir: to_dir,
                    name: to_name,
                } => {
                    let (tp, ti) = match to_dir {
                        Some(s) => dir_of(*s),
                        None => (path.clone(), ino),
                    };
                    (tp, name_in(m, ti, to_name))
                }
            };
            vec![COp::Rename {
                dir: path,
                name: src,
                to_dir,
                to_name,
                replace: *replace,
            }]
        }
        Op::SetAttrs {
            node,
            created,
            modified,
            accessed,
            hidden,
        } => {
            let Some((path, _)) = pick(&v.all, &v.fresh_all, *node) else {
                return Vec::new();
            };
            vec![COp::SetAttrs {
                path: path.clone(),
                created: unix(*created),
                modified: unix(*modified),
                accessed: unix(*accessed),
                hidden: *hidden,
            }]
        }
        Op::Sync => vec![COp::Sync],
        Op::Remount => vec![COp::Remount],
        Op::ManySiblings {
            dir,
            count,
            seed,
            dirs,
        } => {
            let (path, _) = dir_of(*dir);
            (0..*count)
                .map(|i| {
                    let name = if i % 7 == 3 {
                        let base = TRICKY_NAMES[(*seed as usize + i as usize) % TRICKY_NAMES.len()];
                        format!("{base}-{seed:x}-{i}")
                    } else {
                        format!("s{seed:08x}-{i:04}")
                    };
                    if *dirs && i % 3 == 0 {
                        COp::CreateDir {
                            dir: path.clone(),
                            name,
                        }
                    } else {
                        COp::CreateFile {
                            dir: path.clone(),
                            name,
                        }
                    }
                })
                .collect()
        }
        Op::RemoveMany { dir, every } => {
            let (path, ino) = dir_of(*dir);
            m.list(ino)
                .into_iter()
                .enumerate()
                .filter(|(i, _)| i % usize::from((*every).max(1)) == 0)
                .map(|(_, l)| COp::Remove {
                    dir: path.clone(),
                    name: l.name,
                })
                .collect()
        }
        Op::Fragment {
            dir,
            rounds,
            chunk,
            seed,
        } => {
            let (path, _) = dir_of(*dir);
            let a = format!("frag-{seed:08x}-a");
            let b = format!("frag-{seed:08x}-b");
            let mut out = vec![
                COp::CreateFile {
                    dir: path.clone(),
                    name: a.clone(),
                },
                COp::CreateFile {
                    dir: path.clone(),
                    name: b.clone(),
                },
            ];
            let chunk = u64::from(*chunk);
            for r in 0..u64::from(*rounds) {
                for (i, n) in [&a, &b].into_iter().enumerate() {
                    let mut p = path.clone();
                    p.push(n.clone());
                    out.push(COp::Write {
                        path: p,
                        offset: r * chunk,
                        len: chunk,
                        seed: seed.wrapping_add(r as u32 * 2 + i as u32),
                    });
                }
            }
            out
        }
        Op::Swiss {
            dir,
            count,
            big,
            seed,
        } => {
            let (path, _) = dir_of(*dir);
            let name = |i: u32| format!("sw-{seed:08x}-{i:02}");
            let mut out = Vec::new();
            for i in 0..u32::from(*count) {
                out.push(COp::CreateFile {
                    dir: path.clone(),
                    name: name(i),
                });
                let mut p = path.clone();
                p.push(name(i));
                out.push(COp::Write {
                    path: p,
                    offset: 0,
                    len: 4096,
                    seed: seed ^ i,
                });
            }
            for i in (0..u32::from(*count)).step_by(2) {
                out.push(COp::Remove {
                    dir: path.clone(),
                    name: name(i),
                });
            }
            let big_name = format!("sw-{seed:08x}-big");
            out.push(COp::CreateFile {
                dir: path.clone(),
                name: big_name.clone(),
            });
            let mut p = path;
            p.push(big_name);
            out.push(COp::Write {
                path: p,
                offset: 0,
                len: u64::from(*big),
                seed: *seed,
            });
            out
        }
    }
}

/// Size limits that keep sequences inside the volume's free space.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_file: u64,
    /// Total file bytes (all files) may not pass this.
    pub max_total: u64,
}

/// Shrink a write or size change so it fits [`Limits`]. Returns `false` when
/// the op should be dropped.
pub fn fit(op: &mut COp, m: &Model, lim: Limits) -> bool {
    let size = match op {
        COp::Write { path, .. } | COp::SetLen { path, .. } => m
            .resolve(path)
            .and_then(|i| m.content(i))
            .map(|d| d.len() as u64),
        _ => return true,
    };
    let Some(size) = size else {
        return true; // not a file (an error case): send as is
    };
    let room = lim.max_total.saturating_sub(m.total_bytes());
    let cap = lim.max_file.min(size + room).max(size);
    match op {
        COp::Write { offset, len, .. } => {
            if *offset + *len <= cap {
                return true;
            }
            if cap == 0 {
                return false;
            }
            if *offset >= cap {
                *len = (*len).min(cap);
                *offset = cap - *len;
            } else {
                *len = cap - *offset;
            }
            true
        }
        COp::SetLen { len, .. } => {
            *len = (*len).min(cap);
            true
        }
        _ => true,
    }
}
