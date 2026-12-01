//! Clean-room, read-only APFS reader.
//!
//! Implemented from Apple's *Apple File System Reference*. A [`Container`]
//! is opened on a [`macmount_vfs::BlockDevice`] that starts at the container
//! superblock (`NXSB`). Each volume opens as an [`ApfsVolume`], which
//! implements [`macmount_vfs::Filesystem`].
//!
//! ```no_run
//! # use std::sync::Arc;
//! # fn demo(dev: Arc<dyn macmount_vfs::BlockDevice>) -> macmount_vfs::Result<()> {
//! use macmount_vfs::Filesystem;
//! let container = macmount_apfs::Container::open(dev)?;
//! for v in container.volumes() {
//!     println!("{} {} encrypted={}", v.index, v.name, v.encrypted);
//! }
//! let vol = container.open_volume(0)?;
//! let entries = vol.read_dir(vol.root())?;
//! # let _ = entries; Ok(()) }
//! ```
//!
//! Every on-disk value is treated as untrusted: objects are checksum
//! verified, offsets are bounds-checked, tree depth is capped and child
//! levels must strictly decrease, so corrupt input yields `Error::Corrupt`
//! instead of a panic or a loop.

#![forbid(unsafe_code)]

mod btree;
mod bytes;
mod compress;
mod container;
mod names;
mod object;
mod omap;
mod records;
#[cfg(test)]
mod testimg;
mod volume;

pub use container::{role_name, Container, SnapshotInfo, VolumeSummary};
pub use records::SiblingLink;
pub use volume::{ApfsVolume, ROOT_DIR_INO_NUM};
