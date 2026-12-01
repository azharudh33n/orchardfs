//! Walk every HFS+/HFSX volume in a raw disk image and print its tree.
//!
//! ```text
//! cargo run -p orchardfs-hfsplus --example hfswalk -- disk.img [--sha256]
//! ```
//!
//! Output, one line per entry: kind, size, node ID, path (and `-> target`
//! for symlinks, `sha256` for files with `--sha256`).

use std::error::Error;
use std::sync::Arc;

use orchardfs_hfsplus::{walk, HfsPlus};
use orchardfs_partition::{scan, VolumeKind};
use orchardfs_vfs::{BlockDevice, FileDevice, FileKind, Filesystem, SubDevice};
use sha2::{Digest, Sha256};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let image = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("usage: hfswalk <raw image> [--sha256]")?;
    let with_sha = args.iter().any(|a| a == "--sha256");

    let dev: Arc<dyn BlockDevice> = Arc::new(FileDevice::open(image)?);
    let volumes = scan(&*dev)?;
    let mut found = false;
    for v in volumes
        .iter()
        .filter(|v| matches!(v.kind, VolumeKind::HfsPlus | VolumeKind::Hfsx))
    {
        found = true;
        let fs = HfsPlus::open(Arc::new(SubDevice::new(dev.clone(), v.offset, v.len)?))?;
        let info = fs.volume_info();
        println!(
            "# {:?} {:?} at {} ({} bytes): label {:?}, case-sensitive {}, {} of {} bytes free",
            v.scheme,
            info.fs_type,
            v.offset,
            v.len,
            info.label,
            info.case_sensitive,
            info.free_bytes,
            info.total_bytes
        );
        for w in fs.warnings() {
            println!("# warning: {w}");
        }
        walk(&fs, &mut |path, entry, meta| {
            let kind = match entry.kind {
                FileKind::File => "f",
                FileKind::Directory => "d",
                FileKind::Symlink => "l",
                FileKind::Other => "o",
            };
            let mut line = format!("{kind} {:>12} {:>8} {path}", meta.size, entry.id);
            match entry.kind {
                FileKind::Symlink => line += &format!(" -> {}", fs.read_link(entry.id)?),
                FileKind::File if with_sha => {
                    let mut h = Sha256::new();
                    let mut buf = vec![0u8; 1 << 20];
                    let mut off = 0u64;
                    loop {
                        let n = fs.read(entry.id, off, &mut buf)?;
                        if n == 0 {
                            break;
                        }
                        h.update(&buf[..n]);
                        off += n as u64;
                    }
                    let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    line += &format!(" {hex}");
                }
                _ => {}
            }
            println!("{line}");
            Ok(())
        })?;
    }
    if !found {
        return Err("no HFS+ or HFSX volume found".into());
    }
    Ok(())
}
