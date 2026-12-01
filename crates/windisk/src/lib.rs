//! Read-only access to Windows physical disks.
//!
//! * [`PhysicalDisk`]: `\.\PhysicalDriveN` as a [`orchardfs_vfs::BlockDevice`].
//! * [`list_disks`]: number, model, size and bus of every physical disk.
//!
//! Windows only; on other platforms the crate is empty.

mod aligned;
#[cfg(windows)]
mod disk;

#[cfg(windows)]
pub use disk::{list_disks, DiskInfo, PhysicalDisk};
