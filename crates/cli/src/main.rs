//! `orchard`: list, browse, copy from and mount Mac disks and disk images.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use orchardfs_engine::{fs_type_name, open_image, open_volumes, OpenedVolume};
use orchardfs_vfs::{resolve_path, BlockDevice, DirEntry, FileKind, Filesystem, NodeId};
use unicode_normalization::UnicodeNormalization;

#[derive(Parser)]
#[command(
    name = "orchard",
    version,
    about = "Read Mac (APFS, HFS+) disks and disk images on Windows"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Common arguments for commands that work on one volume.
#[derive(clap::Args)]
struct VolumeArgs {
    /// Disk image (.img, .dmg, .iso) or `disk:N` for \\.\PhysicalDriveN
    source: String,
    /// Volume number from `orchard info` (default: the first readable volume)
    #[arg(long)]
    volume: Option<usize>,
}

#[derive(Subcommand)]
enum Command {
    /// List physical disks that hold Mac volumes (needs Administrator)
    List,
    /// Show the Mac volumes of a disk or image
    Info {
        /// Disk image (.img, .dmg, .iso) or `disk:N` for \\.\PhysicalDriveN
        source: String,
    },
    /// List a directory
    Ls {
        #[command(flatten)]
        vol: VolumeArgs,
        /// Directory or file path inside the volume (`/`-separated)
        #[arg(default_value = "/")]
        path: String,
        /// Long format: type, size, modification time
        #[arg(short = 'l')]
        long: bool,
    },
    /// Write a file to standard output
    Cat {
        #[command(flatten)]
        vol: VolumeArgs,
        path: String,
    },
    /// Copy a file (or a directory with -r) out of the volume
    Cp {
        #[command(flatten)]
        vol: VolumeArgs,
        /// Path inside the volume
        path: String,
        /// Destination file or directory on Windows
        dest: PathBuf,
        /// Copy directories recursively
        #[arg(short = 'r')]
        recursive: bool,
    },
    /// Print the directory tree of a volume
    Tree {
        #[command(flatten)]
        vol: VolumeArgs,
        /// Start directory
        #[arg(default_value = "/")]
        path: String,
    },
    /// Mount a volume as a drive letter until Ctrl+C (needs WinFsp)
    Mount {
        #[command(flatten)]
        vol: VolumeArgs,
        /// Drive letter, e.g. `O` (default: highest free letter)
        #[arg(long)]
        letter: Option<char>,
        /// Show hidden Mac files (dot files, Finder-hidden) as normal files
        #[arg(long)]
        show_hidden: bool,
    },
}

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("orchard: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cmd: Command) -> Result<()> {
    match cmd {
        Command::List => list(),
        Command::Info { source } => info(&source),
        Command::Ls { vol, path, long } => ls(&open_fs(&vol)?, &path, long),
        Command::Cat { vol, path } => cat(&open_fs(&vol)?, &path),
        Command::Cp {
            vol,
            path,
            dest,
            recursive,
        } => cp(&open_fs(&vol)?, &path, &dest, recursive),
        Command::Tree { vol, path } => tree(&open_fs(&vol)?, &path),
        Command::Mount {
            vol,
            letter,
            show_hidden,
        } => mount(&vol, letter, show_hidden),
    }
}

// ----- sources and volumes -------------------------------------------------

const ADMIN_HINT: &str =
    "reading physical disks needs Administrator rights; run this from an elevated terminal";

fn open_source(source: &str) -> Result<Arc<dyn BlockDevice>> {
    if let Some(n) = source.strip_prefix("disk:") {
        let n: u32 = n
            .parse()
            .map_err(|_| format!("bad disk number in '{source}' (use disk:N)"))?;
        return open_disk(n);
    }
    let path = Path::new(source);
    open_image(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
}

#[cfg(windows)]
fn open_disk(n: u32) -> Result<Arc<dyn BlockDevice>> {
    match orchardfs_windisk::PhysicalDisk::open(n) {
        Ok(d) => Ok(Arc::new(d)),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(format!("disk:{n}: access denied; {ADMIN_HINT}"))
        }
        Err(e) => Err(format!("cannot open disk:{n}: {e}")),
    }
}

#[cfg(not(windows))]
fn open_disk(_n: u32) -> Result<Arc<dyn BlockDevice>> {
    Err("disk:N sources are only supported on Windows".into())
}

fn volumes_of(source: &str) -> Result<Vec<OpenedVolume>> {
    let dev = open_source(source)?;
    let vols = open_volumes(dev).map_err(|e| format!("cannot read {source}: {e}"))?;
    if vols.is_empty() {
        let mut msg = format!("no Mac volumes found on {source}");
        if source.to_ascii_lowercase().ends_with(".dmg") {
            msg.push_str(
                " (compressed .dmg images are not supported; convert with `hdiutil convert -format UDRW` or UDTO)",
            );
        }
        return Err(msg);
    }
    Ok(vols)
}

fn open_fs(args: &VolumeArgs) -> Result<Arc<dyn Filesystem>> {
    let vols = volumes_of(&args.source)?;
    let vol = match args.volume {
        Some(i) => vols
            .get(i)
            .ok_or_else(|| format!("no volume {i} on {} (it has {})", args.source, vols.len()))?,
        None => vols
            .iter()
            .find(|v| v.fs.is_some())
            .ok_or_else(|| format!("no readable volume on {}: {}", args.source, reasons(&vols)))?,
    };
    match (&vol.fs, &vol.unavailable_reason) {
        (Some(fs), _) => Ok(fs.clone()),
        (None, reason) => Err(format!(
            "volume '{}' is unavailable: {}",
            vol.name,
            reason.as_deref().unwrap_or("unknown")
        )),
    }
}

fn reasons(vols: &[OpenedVolume]) -> String {
    vols.iter()
        .map(|v| {
            format!(
                "{}: {}",
                v.name,
                v.unavailable_reason.as_deref().unwrap_or("ok")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// ----- formatting -----------------------------------------------------------

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Name for display: composed (NFC) as Windows shows text.
fn display(name: &str) -> String {
    name.nfc().collect()
}

/// `YYYY-MM-DD HH:MM` in UTC.
fn format_time(t: Option<SystemTime>) -> String {
    let Some(secs) = t
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
    else {
        return "-".repeat(16);
    };
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

fn kind_char(k: FileKind) -> char {
    match k {
        FileKind::File => '-',
        FileKind::Directory => 'd',
        FileKind::Symlink => 'l',
        FileKind::Other => '?',
    }
}

fn fs_err(path: &str) -> impl Fn(orchardfs_vfs::Error) -> String + '_ {
    move |e| format!("{path}: {e}")
}

// ----- commands -------------------------------------------------------------

fn print_volumes(prefix: &str, vols: &[OpenedVolume]) {
    for (i, v) in vols.iter().enumerate() {
        let status = match &v.unavailable_reason {
            None => "ok".to_string(),
            Some(r) => format!("unavailable: {r}"),
        };
        println!(
            "  [{i}] {prefix}{:<8} {:<7} {:<24} size {:>10}  free {:>10}{}  {status}",
            v.id_suffix,
            fs_type_name(v.fs_type),
            display(&v.name),
            human(v.size),
            human(v.free),
            if v.encrypted { "  encrypted" } else { "" },
        );
    }
}

#[cfg(windows)]
fn list() -> Result<()> {
    let disks = orchardfs_windisk::list_disks().map_err(|e| format!("cannot list disks: {e}"))?;
    let mut denied = 0;
    let mut shown = 0;
    for d in &disks {
        let source = format!("disk:{}", d.number);
        let model = if d.model.is_empty() {
            "(unknown model)"
        } else {
            d.model.as_str()
        };
        let header = format!(
            "{source}  {model}  {}  {}{}",
            human(d.size),
            d.bus_type,
            if d.is_external() { ", external" } else { "" }
        );
        let vols = match open_disk(d.number)
            .and_then(|dev| open_volumes(dev).map_err(|e| format!("{source}: {e}")))
        {
            Ok(v) => v,
            Err(e) if e.contains("access denied") => {
                denied += 1;
                println!("{header}  (not readable without Administrator rights)");
                continue;
            }
            Err(e) => {
                eprintln!("orchard: {e}");
                continue;
            }
        };
        if vols.is_empty() {
            continue;
        }
        shown += 1;
        println!("{header}");
        print_volumes(&format!("disk{}/", d.number), &vols);
    }
    if denied > 0 {
        return Err(format!("could not read {denied} disk(s): {ADMIN_HINT}"));
    }
    if shown == 0 {
        println!("No Mac volumes found on {} disk(s).", disks.len());
    }
    Ok(())
}

#[cfg(not(windows))]
fn list() -> Result<()> {
    Err("`orchard list` is only supported on Windows".into())
}

fn info(source: &str) -> Result<()> {
    let vols = volumes_of(source)?;
    println!("{source}");
    print_volumes("", &vols);
    for (i, v) in vols.iter().enumerate() {
        if let Some(fs) = &v.fs {
            let vi = fs.volume_info();
            let uuid = vi
                .uuid
                .map(|u| u.iter().map(|b| format!("{b:02x}")).collect::<String>());
            println!(
                "  [{i}] block size {}, {}, uuid {}",
                vi.block_size,
                if vi.case_sensitive {
                    "case-sensitive"
                } else {
                    "case-insensitive"
                },
                uuid.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(())
}

fn ls(fs: &Arc<dyn Filesystem>, path: &str, long: bool) -> Result<()> {
    let target = resolve_path(&**fs, path).map_err(fs_err(path))?;
    let mut entries = if target.kind == FileKind::Directory {
        fs.read_dir(target.id).map_err(fs_err(path))?
    } else {
        vec![target]
    };
    entries.sort_by_cached_key(|e| display(&e.name).to_lowercase());
    let out = io::stdout();
    let mut out = BufWriter::new(out.lock());
    for e in &entries {
        let name = display(&e.name);
        let line = if long {
            let meta = fs.metadata(e.id).map_err(fs_err(&name))?;
            let link = match e.kind {
                FileKind::Symlink => fs
                    .read_link(e.id)
                    .map(|t| format!(" -> {t}"))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            format!(
                "{}{:o} {:>12} {} {name}{link}",
                kind_char(e.kind),
                meta.mode,
                meta.size,
                format_time(meta.modified)
            )
        } else if e.kind == FileKind::Directory {
            format!("{name}/")
        } else {
            name
        };
        writeln!(out, "{line}").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

/// Copy the content of `id` into `w`.
fn copy_data(fs: &dyn Filesystem, id: NodeId, w: &mut dyn Write) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    loop {
        let n = fs.read(id, off, &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(off);
        }
        w.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        off += n as u64;
    }
}

fn cat(fs: &Arc<dyn Filesystem>, path: &str) -> Result<()> {
    let e = resolve_path(&**fs, path).map_err(fs_err(path))?;
    let out = io::stdout();
    let mut out = out.lock();
    match e.kind {
        FileKind::Directory => Err(format!("{path}: is a directory")),
        FileKind::Symlink => {
            let t = fs.read_link(e.id).map_err(fs_err(path))?;
            out.write_all(t.as_bytes()).map_err(|e| e.to_string())
        }
        _ => copy_data(&**fs, e.id, &mut out)
            .map(drop)
            .map_err(|e| format!("{path}: {e}")),
    }
}

fn cp(fs: &Arc<dyn Filesystem>, path: &str, dest: &Path, recursive: bool) -> Result<()> {
    let e = resolve_path(&**fs, path).map_err(fs_err(path))?;
    if e.kind == FileKind::Directory && !recursive {
        return Err(format!("{path}: is a directory (use -r)"));
    }
    let name = if e.id == fs.root() {
        fs.volume_info().label
    } else {
        e.name.clone()
    };
    let target = if dest.is_dir() {
        dest.join(orchardfs_winmount::names::to_windows(&name))
    } else {
        dest.to_path_buf()
    };
    let mut count = 0u64;
    copy_node(&**fs, &e, &target, &mut count, &mut WalkGuard::default())?;
    eprintln!("copied {count} file(s) to {}", target.display());
    Ok(())
}

/// Deepest directory level that `tree` and `cp -r` descend to.
const MAX_DEPTH: usize = 256;

/// Guard for recursive walks over an untrusted volume. A directory that
/// contains itself (an HFS+ directory hard link to an ancestor, a hostile
/// APFS directory record) would recurse forever, and directories linked
/// many times could make the walk exponential. Each directory is entered
/// at most once per walk, and no deeper than [`MAX_DEPTH`]; skipped
/// directories are reported on standard error.
#[derive(Default)]
struct WalkGuard {
    /// Directories entered so far (on the current path or earlier).
    visited: HashSet<NodeId>,
    depth: usize,
}

impl WalkGuard {
    /// Whether to enter directory `id` (shown as `name`). Call
    /// [`WalkGuard::leave`] after a `true`.
    fn enter(&mut self, id: NodeId, name: &str) -> bool {
        if self.depth >= MAX_DEPTH {
            eprintln!(
                "orchard: warning: skipped {}: more than {MAX_DEPTH} directory levels",
                display(name)
            );
            return false;
        }
        if !self.visited.insert(id) {
            eprintln!(
                "orchard: warning: skipped {}: directory already visited (directory cycle or hard link)",
                display(name)
            );
            return false;
        }
        self.depth += 1;
        true
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }
}

/// Copy one entry. Symlinks become small files holding the link target,
/// as on a mounted volume; device nodes, FIFOs and sockets are skipped.
fn copy_node(
    fs: &dyn Filesystem,
    e: &DirEntry,
    target: &Path,
    count: &mut u64,
    guard: &mut WalkGuard,
) -> Result<()> {
    let err = |x: io::Error| format!("{}: {x}", target.display());
    match e.kind {
        FileKind::Directory => {
            if !guard.enter(e.id, &e.name) {
                return Ok(());
            }
            fs::create_dir_all(target).map_err(err)?;
            for child in fs
                .read_dir(e.id)
                .map_err(|x| format!("{}: {x}", display(&e.name)))?
            {
                let t = target.join(orchardfs_winmount::names::to_windows(&child.name));
                copy_node(fs, &child, &t, count, guard)?;
            }
            guard.leave();
        }
        FileKind::File => {
            let mut w = BufWriter::new(File::create(target).map_err(err)?);
            copy_data(fs, e.id, &mut w).map_err(|x| format!("{}: {x}", display(&e.name)))?;
            w.flush().map_err(err)?;
            *count += 1;
        }
        FileKind::Symlink => {
            let t = fs
                .read_link(e.id)
                .map_err(|x| format!("{}: {x}", display(&e.name)))?;
            fs::write(target, t).map_err(err)?;
            *count += 1;
        }
        FileKind::Other => eprintln!("orchard: skipped special file {}", display(&e.name)),
    }
    Ok(())
}

fn tree(fs: &Arc<dyn Filesystem>, path: &str) -> Result<()> {
    let start = resolve_path(&**fs, path).map_err(fs_err(path))?;
    let out = io::stdout();
    let mut out = BufWriter::new(out.lock());
    writeln!(out, "{path}").map_err(|e| e.to_string())?;
    let (mut dirs, mut files) = (0u64, 0u64);
    let mut guard = WalkGuard::default();
    guard.enter(start.id, path);
    tree_dir(
        &**fs,
        start.id,
        "",
        &mut out,
        &mut (&mut dirs, &mut files),
        &mut guard,
    )?;
    writeln!(out, "\n{dirs} directories, {files} files").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())
}

/// Print the entries of `dir`; `counts` is (directories, files).
fn tree_dir(
    fs: &dyn Filesystem,
    dir: NodeId,
    prefix: &str,
    out: &mut dyn Write,
    counts: &mut (&mut u64, &mut u64),
    guard: &mut WalkGuard,
) -> Result<()> {
    let mut entries = fs.read_dir(dir).map_err(|e| e.to_string())?;
    entries.sort_by_cached_key(|e| display(&e.name).to_lowercase());
    for (i, e) in entries.iter().enumerate() {
        let last = i + 1 == entries.len();
        let link = match e.kind {
            FileKind::Symlink => fs
                .read_link(e.id)
                .map(|t| format!(" -> {t}"))
                .unwrap_or_default(),
            _ => String::new(),
        };
        writeln!(
            out,
            "{prefix}{}{}{link}",
            if last { "`-- " } else { "|-- " },
            display(&e.name)
        )
        .map_err(|e| e.to_string())?;
        if e.kind == FileKind::Directory {
            *counts.0 += 1;
            if guard.enter(e.id, &e.name) {
                let next = format!("{prefix}{}", if last { "    " } else { "|   " });
                tree_dir(fs, e.id, &next, out, counts, guard)?;
                guard.leave();
            }
        } else {
            *counts.1 += 1;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn mount(vol: &VolumeArgs, letter: Option<char>, show_hidden: bool) -> Result<()> {
    let fs = open_fs(vol)?;
    let opts = orchardfs_winmount::MountOptions {
        letter,
        label: None,
        show_hidden,
    };
    let handle = orchardfs_winmount::mount(fs, opts).map_err(|e| e.to_string())?;
    println!(
        "Mounted at {}:\\ (read-only). Press Ctrl+C to unmount.",
        handle.letter()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .map_err(|e| format!("cannot install Ctrl+C handler: {e}"))?;
    let _ = rx.recv();
    let letter = handle.letter();
    handle.unmount();
    println!("Unmounted {letter}:");
    Ok(())
}

#[cfg(not(windows))]
fn mount(_vol: &VolumeArgs, _letter: Option<char>, _show_hidden: bool) -> Result<()> {
    Err("`orchard mount` is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_times_and_sizes() {
        assert_eq!(format_time(Some(UNIX_EPOCH)), "1970-01-01 00:00");
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_709_251_199); // 2024-02-29 23:59:59
        assert_eq!(format_time(Some(t)), "2024-02-29 23:59");
        assert_eq!(format_time(None), "----------------");
        assert_eq!(human(999), "999 B");
        assert_eq!(human(1_500_000), "1.5 MB");
    }

    #[test]
    fn cli_parses() {
        let cli =
            Cli::try_parse_from(["orchard", "ls", "x.img", "/a", "-l", "--volume", "1"]).unwrap();
        assert!(matches!(cli.command, Command::Ls { long: true, .. }));
        let cli = Cli::try_parse_from(["orchard", "mount", "disk:2", "--letter", "O"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Mount {
                letter: Some('O'),
                ..
            }
        ));
        assert!(Cli::try_parse_from(["orchard", "cp", "x.img", "/a"]).is_err());
    }

    /// Synthetic volume of directories only: node -> children (name, id).
    struct Dirs(std::collections::HashMap<NodeId, Vec<(&'static str, NodeId)>>);

    impl Filesystem for Dirs {
        fn volume_info(&self) -> orchardfs_vfs::VolumeInfo {
            orchardfs_vfs::VolumeInfo {
                fs_type: orchardfs_vfs::FsType::HfsPlus,
                label: "Cycle".into(),
                uuid: None,
                total_bytes: 0,
                free_bytes: 0,
                block_size: 4096,
                case_sensitive: false,
            }
        }
        fn root(&self) -> NodeId {
            1
        }
        fn lookup(&self, parent: NodeId, name: &str) -> orchardfs_vfs::Result<Option<DirEntry>> {
            Ok(self.read_dir(parent)?.into_iter().find(|e| e.name == name))
        }
        fn read_dir(&self, dir: NodeId) -> orchardfs_vfs::Result<Vec<DirEntry>> {
            let kids = self.0.get(&dir).ok_or(orchardfs_vfs::Error::NotFound)?;
            Ok(kids
                .iter()
                .map(|&(name, id)| DirEntry {
                    name: name.into(),
                    id,
                    kind: FileKind::Directory,
                })
                .collect())
        }
        fn metadata(&self, _: NodeId) -> orchardfs_vfs::Result<orchardfs_vfs::Metadata> {
            Err(orchardfs_vfs::Error::NotFound)
        }
        fn read(&self, _: NodeId, _: u64, _: &mut [u8]) -> orchardfs_vfs::Result<usize> {
            Err(orchardfs_vfs::Error::IsADirectory)
        }
        fn read_link(&self, _: NodeId) -> orchardfs_vfs::Result<String> {
            Err(orchardfs_vfs::Error::NotFound)
        }
        fn list_xattrs(&self, _: NodeId) -> orchardfs_vfs::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn get_xattr(&self, _: NodeId, _: &str) -> orchardfs_vfs::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    /// `/a/loop` is the root again and `/a/b/up` is `/a`: two cycles.
    fn cyclic() -> Dirs {
        Dirs(
            [
                (1, vec![("a", 2)]),
                (2, vec![("b", 3), ("loop", 1)]),
                (3, vec![("up", 2), ("c", 4)]),
                (4, vec![]),
            ]
            .into(),
        )
    }

    fn tree_text(fs: &dyn Filesystem) -> (String, u64) {
        let mut out = Vec::new();
        let (mut dirs, mut files) = (0, 0);
        let mut guard = WalkGuard::default();
        guard.enter(fs.root(), "/");
        tree_dir(
            fs,
            fs.root(),
            "",
            &mut out,
            &mut (&mut dirs, &mut files),
            &mut guard,
        )
        .unwrap();
        (String::from_utf8(out).unwrap(), dirs)
    }

    #[test]
    fn tree_stops_at_directory_cycles() {
        let (text, dirs) = tree_text(&cyclic());
        // Every entry is listed once; the cycles are not followed.
        assert_eq!(text.lines().count(), 5, "{text}");
        assert_eq!(dirs, 5);
        assert!(text.contains("loop") && text.contains("up") && text.contains("c"));
    }

    #[test]
    fn tree_depth_is_bounded() {
        // A chain of 10,000 nested directories (as a hostile volume can
        // describe without any cycle): no stack overflow, cut at MAX_DEPTH.
        let n: NodeId = 10_000;
        let fs = Dirs((1..=n).map(|i| (i, vec![("d", i + 1)])).collect());
        let (text, _) = tree_text(&fs);
        assert_eq!(text.lines().count(), MAX_DEPTH);
    }

    #[test]
    fn cp_stops_at_directory_cycles() {
        let fs: Arc<dyn Filesystem> = Arc::new(cyclic());
        let dest = std::env::temp_dir().join(format!("orchard-cp-cycle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).unwrap();
        cp(&fs, "/", &dest, true).unwrap();
        let root = dest.join("Cycle");
        assert!(root.join("a").join("b").join("c").is_dir());
        // The cycle entries are skipped, not copied as endless trees.
        assert!(!root.join("a").join("loop").exists());
        assert!(!root.join("a").join("b").join("up").exists());
        fs::remove_dir_all(&dest).unwrap();
    }
}
