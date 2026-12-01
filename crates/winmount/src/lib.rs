//! Mount a read-only [`Filesystem`] as a Windows drive letter with WinFsp.
//!
//! ```no_run
//! # #[cfg(windows)]
//! # fn demo(fs: std::sync::Arc<dyn orchardfs_vfs::Filesystem>) -> Result<(), orchardfs_winmount::MountError> {
//! use orchardfs_winmount::{mount, MountOptions};
//! let handle = mount(fs, MountOptions::default())?;
//! println!("mounted at {}:", handle.letter());
//! handle.unmount(); // or drop it
//! # Ok(()) }
//! ```
//!
//! Behaviour:
//!
//! * Read-only volume. Create, write, delete, rename and every "set" call
//!   fail with `STATUS_MEDIA_WRITE_PROTECTED`.
//! * Files have `FILE_ATTRIBUTE_READONLY`. Finder-hidden items and names
//!   starting with `.` have `FILE_ATTRIBUTE_HIDDEN` unless
//!   [`MountOptions::show_hidden`] is set.
//! * Names are shown in NFC, with characters Windows forbids mapped to
//!   private-use characters (see [`names`]).
//! * Symbolic links are shown as small read-only files whose content is the
//!   link target (as Git does with `core.symlinks=false`). Mac targets are
//!   POSIX paths, often absolute (`/Users/...`), which have no meaning on
//!   Windows, so they are not turned into reparse points.
//! * Lookups are case-insensitive when the volume is.
//! * The file system name reported to Windows is `NTFS`. The WinFsp FAQ
//!   notes that some programs, notably elevated ones, refuse to run from or
//!   open files on a volume whose file system name is not `NTFS`. The real
//!   type (HFS+/APFS) is shown by the Orchard CLI and app instead.

pub mod names;

#[cfg(windows)]
mod fs;
#[cfg(windows)]
mod mount;

#[cfg(windows)]
pub use mount::{free_drive_letters, mount, MountError, MountHandle, MountOptions};
