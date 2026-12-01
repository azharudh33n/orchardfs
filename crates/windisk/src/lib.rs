//! Read-only access to Windows physical disks, and safe removal.
//!
//! * [`PhysicalDisk`]: `\.\PhysicalDriveN` as a [`orchardfs_vfs::BlockDevice`].
//! * [`list_disks`]: number, model, size and bus of every physical disk.
//! * [`eject_device`]: eject a disk as "Safely Remove Hardware" does (call
//!   it in the user's session).
//!
//! Windows only; on other platforms only [`eject_device`] exists, and it
//! always fails.

mod aligned;
#[cfg(windows)]
mod disk;
mod eject;

#[cfg(windows)]
pub use disk::{list_disks, DiskInfo, PhysicalDisk};
pub use eject::{eject_device, veto_reason, EjectOutcome};
