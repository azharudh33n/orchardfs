//! Windows volumes on a physical disk (Windows only).
//!
//! [`crate::PhysicalDisk::open_writable`] refuses a disk on which Windows
//! uses a volume, because Windows would then cache and write that region
//! itself. A volume counts as in use when it has a drive letter or folder
//! mount point, or a file system is mounted on it
//! (`FSCTL_IS_VOLUME_MOUNTED`). A volume Windows only lists, with no file
//! system mounted and no path (an unrecognized partition such as HFS+ or
//! APFS, or an EFI system partition nobody opened), does not count: it has
//! no cache and nothing writes to it.
//!
//! The check runs when the disk is opened. Windows mounts a file system on
//! first access, so a program that opens such a volume afterwards can still
//! do so; the service then owns the disk exclusively by policy (one
//! writable mount per disk). Windows itself also refuses raw writes into
//! the range of a mounted volume, which backs this up.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetVolumePathNamesForVolumeNameW,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::Ioctl::FSCTL_IS_VOLUME_MOUNTED;

use crate::disk::{ioctl, le_u32};

/// One Windows volume, as far as the in-use check needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeOnDisk {
    /// `\\?\Volume{GUID}\`.
    pub name: String,
    /// Disk numbers holding the volume's extents.
    pub disks: Vec<u32>,
    /// Drive letters and folder mount points (`E:\`, `C:\mnt\x\`).
    pub paths: Vec<String>,
    /// A file system is mounted on the volume.
    pub mounted: bool,
}

impl VolumeOnDisk {
    /// Windows uses this volume (see the module documentation).
    pub fn in_use(&self) -> bool {
        self.mounted || !self.paths.is_empty()
    }
}

/// Readable descriptions of the volumes in use on disk `number`. Empty
/// when the disk may be opened for writing.
pub fn in_use_on(number: u32, volumes: &[VolumeOnDisk]) -> Vec<String> {
    volumes
        .iter()
        .filter(|v| v.disks.contains(&number) && v.in_use())
        .map(|v| match v.paths.first() {
            Some(p) => p.clone(),
            None => v.name.clone(),
        })
        .collect()
}

/// Disk numbers in a VOLUME_DISK_EXTENTS reply: a count at 0, then 24-byte
/// DISK_EXTENTs from offset 8, each starting with the disk number.
pub(crate) fn parse_disk_extents(b: &[u8]) -> Vec<u32> {
    let n = le_u32(b, 0).unwrap_or(0) as usize;
    let mut disks: Vec<u32> = (0..n.min(64))
        .filter_map(|i| le_u32(b, 8 + 24 * i))
        .collect();
    disks.sort_unstable();
    disks.dedup();
    disks
}

/// Split a NUL-separated list that ends with an empty string.
fn multi_sz(units: &[u16]) -> Vec<String> {
    units
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// Every volume Windows knows, with its disks, paths and mount state.
/// Volumes that can't be queried (for example a card reader without media)
/// are listed with no disks.
pub fn list_volumes() -> io::Result<Vec<VolumeOnDisk>> {
    let mut out = Vec::new();
    let mut buf = [0u16; 64];
    // SAFETY: `buf` is a live, writable buffer; its length is passed by the slice.
    let find = unsafe { FindFirstVolumeW(&mut buf) }.map_err(io::Error::from)?;
    loop {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        out.push(query_volume(String::from_utf16_lossy(&buf[..len])));
        // SAFETY: `find` came from FindFirstVolumeW; `buf` as above.
        if unsafe { FindNextVolumeW(find, &mut buf) }.is_err() {
            break;
        }
    }
    // SAFETY: `find` is closed once.
    unsafe {
        let _ = FindVolumeClose(find);
    }
    Ok(out)
}

fn query_volume(name: String) -> VolumeOnDisk {
    let paths = volume_paths(&name);
    // The volume device itself: no trailing backslash. Opened without
    // read or write access, which does not mount a file system.
    let device = name.trim_end_matches('\\');
    let (disks, mounted) = match open_query(device) {
        Ok(f) => (
            ioctl(&f, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, 8 + 24 * 32)
                .map(|b| parse_disk_extents(&b))
                .unwrap_or_default(),
            ioctl(&f, FSCTL_IS_VOLUME_MOUNTED, None, 0).is_ok(),
        ),
        Err(_) => (Vec::new(), false),
    };
    VolumeOnDisk {
        name,
        disks,
        paths,
        mounted,
    }
}

fn open_query(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(path)
}

/// Drive letters and mount folders of a volume (`\\?\Volume{GUID}\`).
fn volume_paths(name: &str) -> Vec<String> {
    let wide = HSTRING::from(name);
    let mut buf = vec![0u16; 1024];
    for _ in 0..2 {
        let mut needed = 0u32;
        // SAFETY: `wide` is NUL-terminated; `buf` is live and its length
        // is passed by the slice; `needed` is a live out-parameter.
        let r = unsafe {
            GetVolumePathNamesForVolumeNameW(PCWSTR(wide.as_ptr()), Some(&mut buf), &raw mut needed)
        };
        match r {
            Ok(()) => return multi_sz(&buf),
            Err(_) if needed as usize > buf.len() && needed < 1 << 16 => {
                buf = vec![0u16; needed as usize];
            }
            Err(_) => break,
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(name: &str, disks: &[u32], paths: &[&str], mounted: bool) -> VolumeOnDisk {
        VolumeOnDisk {
            name: name.into(),
            disks: disks.to_vec(),
            paths: paths.iter().map(|p| p.to_string()).collect(),
            mounted,
        }
    }

    #[test]
    fn only_used_volumes_on_that_disk_block_writing() {
        let vols = [
            // System disk.
            vol(r"\\?\Volume{c}\", &[0], &[r"C:\"], true),
            // Mac disk 3: EFI partition and HFS+ partition, both unused.
            vol(r"\\?\Volume{efi}\", &[3], &[], false),
            vol(r"\\?\Volume{hfs}\", &[3], &[], false),
            // A spanned volume on disks 4 and 5, mounted, no letter.
            vol(r"\\?\Volume{span}\", &[4, 5], &[], true),
            // A card reader slot without media.
            vol(r"\\?\Volume{empty}\", &[], &[], false),
        ];
        assert!(in_use_on(3, &vols).is_empty());
        assert_eq!(in_use_on(0, &vols), [r"C:\"]);
        assert_eq!(in_use_on(5, &vols), [r"\\?\Volume{span}\"]);
        assert!(in_use_on(9, &vols).is_empty());

        // The same Mac disk after Windows mounted its EFI partition, or
        // after someone gave the HFS+ partition a folder mount point.
        let mut v = vols.to_vec();
        v[1].mounted = true;
        assert_eq!(in_use_on(3, &v), [r"\\?\Volume{efi}\"]);
        let mut v = vols.to_vec();
        v[2].paths.push(r"C:\mnt\mac\".into());
        assert_eq!(in_use_on(3, &v), [r"C:\mnt\mac\"]);
    }

    #[test]
    fn disk_extents_parse() {
        let mut b = vec![0u8; 8 + 24 * 3];
        b[0..4].copy_from_slice(&3u32.to_le_bytes());
        for (i, d) in [5u32, 2, 5].iter().enumerate() {
            b[8 + 24 * i..12 + 24 * i].copy_from_slice(&d.to_le_bytes());
        }
        assert_eq!(parse_disk_extents(&b), [2, 5]);
        assert!(parse_disk_extents(&[]).is_empty());
        // A count larger than the reply is cut to what is there.
        b[0..4].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(parse_disk_extents(&b), [2, 5]);
    }

    #[test]
    fn multi_sz_splits() {
        let w: Vec<u16> = "C:\\\0D:\\mnt\\\0\0".encode_utf16().collect();
        assert_eq!(multi_sz(&w), [r"C:\", r"D:\mnt\"]);
        assert!(multi_sz(&[0, 0]).is_empty());
    }

    #[test]
    fn the_system_volume_is_listed_and_in_use() {
        // Read-only queries of this PC's volumes.
        let vols = list_volumes().unwrap();
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let c = vols
            .iter()
            .find(|v| {
                v.paths
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&format!("{system}\\")))
            })
            .expect("system volume listed");
        assert!(c.in_use());
        assert!(!c.disks.is_empty(), "{c:?}");
        assert!(!in_use_on(c.disks[0], &vols).is_empty());
    }
}
