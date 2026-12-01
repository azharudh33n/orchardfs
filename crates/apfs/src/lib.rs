//! Clean-room, read-only APFS reader.
//!
//! Implemented from Apple's *Apple File System Reference*. A [`Container`]
//! is opened on a [`orchardfs_vfs::BlockDevice`] that starts at the container
//! superblock (`NXSB`). Each volume opens as an [`ApfsVolume`], which
//! implements [`orchardfs_vfs::Filesystem`].
//!
//! ```no_run
//! # use std::sync::Arc;
//! # fn demo(dev: Arc<dyn orchardfs_vfs::BlockDevice>) -> orchardfs_vfs::Result<()> {
//! use orchardfs_vfs::Filesystem;
//! let container = orchardfs_apfs::Container::open(dev)?;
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
//!
//! # Encrypted volumes
//!
//! Software-encrypted volumes ([`VolumeSummary::encrypted`]) are refused by
//! [`Container::open_volume`] and opened with
//! [`Container::open_encrypted_volume`], which takes the volume password (or
//! the personal recovery key). A password that matches no unlock record
//! fails with an error for which [`is_wrong_password`] returns `true`; every
//! other failure is an ordinary `Corrupt`/`Unsupported`/`Io` error.
//! Hardware encryption (T2, Apple silicon internal storage) is not supported.

#![forbid(unsafe_code)]

mod btree;
mod bytes;
mod compress;
mod container;
mod crypto;
mod keybag;
mod names;
mod object;
mod omap;
mod records;
#[cfg(test)]
mod testimg;
mod volume;

pub use container::{role_name, Container, SnapshotInfo, VolumeSummary};
pub use keybag::WrongPassword;
pub use records::SiblingLink;
pub use volume::{ApfsVolume, ROOT_DIR_INO_NUM};

/// True when `e` reports a password that unlocks none of the volume's
/// unlock records (from [`Container::open_encrypted_volume`]).
///
/// The signal is an `Error::Io` of kind `PermissionDenied` whose payload is
/// [`WrongPassword`]; this keeps `orchardfs_vfs::Error` unchanged while letting
/// callers tell a mistyped password from a damaged keybag without matching
/// message text.
pub fn is_wrong_password(e: &orchardfs_vfs::Error) -> bool {
    match e {
        orchardfs_vfs::Error::Io(io) => io
            .get_ref()
            .is_some_and(|inner| inner.is::<WrongPassword>()),
        _ => false,
    }
}
