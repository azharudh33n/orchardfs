//! Access to Windows physical disks, and safe removal.
//!
//! * [`PhysicalDisk`]: `\.\PhysicalDriveN` as a read-only
//!   [`orchardfs_vfs::BlockDevice`].
//! * [`PhysicalDisk::open_writable`]: the same disk as an
//!   [`orchardfs_vfs::WritableBlockDevice`] ([`WritablePhysicalDisk`]),
//!   refused while Windows uses a volume on it ([`volumes`]).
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
pub mod volumes;

#[cfg(windows)]
pub use disk::{list_disks, DiskInfo, PhysicalDisk, WritablePhysicalDisk};
pub use eject::{eject_device, veto_reason, EjectOutcome};
