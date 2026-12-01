//! Mount a [`Filesystem`] as a Windows drive letter with WinFsp, read-only
//! or (opt-in) with write access.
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
//! * The file system name reported to Windows is the real one: `APFS` or
//!   `HFS+` (`GetVolumeInformation`, the drive's Properties). The WinFsp FAQ
//!   notes that some programs, notably elevated ones, refuse to run from or
//!   open files on a volume whose file system name is not `NTFS`. That
//!   trade-off is accepted: claiming `NTFS` hid the drive's real nature
//!   from people and from security tools that key off the file system or
//!   removable media. WinFsp has no volume parameter to mark the volume as
//!   removable media, so the drive shows as a local disk.
//! * Access: by default every local user can read the volume, like a USB
//!   stick ([`mount`]). [`mount_with_owner`] limits it to one user plus
//!   SYSTEM and Administrators (the service uses it for unlocked encrypted
//!   volumes). The descriptor is the same for every file; WinFsp checks it
//!   on every open.
//! * Drive letters: lowest free letter from `D:`, skipping letters that any
//!   logon session uses (see [`free_drive_letters`]).
//!
//! # Writable mounts
//!
//! [`mount_writable`] mounts a [`orchardfs_vfs::FilesystemMut`]. The
//! caller decides whether writing is allowed (opt-in, consent, one writer
//! per disk); this crate only maps Windows requests:
//!
//! * The volume is not read-only. Files no longer carry
//!   `FILE_ATTRIBUTE_READONLY`; symlinks (shown as files) and special files
//!   can be deleted and renamed, but opening them to write data is
//!   "access denied".
//! * Create file or folder (`FILE_DIRECTORY_FILE`), overwrite / supersede
//!   (truncate; HIDDEN set or replaced), write (also append, i.e. write to
//!   end of file, and paging writes that never extend the file), set file
//!   size (allocation sizes are remembered for Windows only: HFS+ has no
//!   preallocation; a smaller allocation truncates), set times and the
//!   HIDDEN attribute (Finder hidden flag; READONLY, ARCHIVE and other
//!   attributes are ignored), delete (a non-empty folder answers
//!   `STATUS_DIRECTORY_NOT_EMPTY`; the delete happens at Cleanup, as
//!   Windows requires), rename and move (`ReplaceIfExists` replaces a file,
//!   never a folder), flush (syncs the volume), free space from the volume.
//! * Names go through [`names::new_mac_name`]: private-use characters map
//!   back (`U+F03A` to `:`); names a Mac cannot store (`/` or NUL after
//!   mapping, `.`, `..`) are refused with `STATUS_OBJECT_NAME_INVALID`.
//! * Not supported, refused the way Windows expects from a file system
//!   that lacks the feature: alternate data streams (the volume does not
//!   report named streams, so Windows rejects `file:stream` names and
//!   copies skip streams), extended attributes (`STATUS_EAS_NOT_SUPPORTED`),
//!   reparse points and volume labels (`STATUS_NOT_SUPPORTED`). Setting a
//!   security descriptor succeeds and changes nothing: every item keeps the
//!   mount's one descriptor (Mac volumes have no Windows ACLs), and
//!   failing would break saves that copy ACLs (`ReplaceFile`).
//! * Caching is conservative. Windows may reuse file information for one
//!   second only (read-only mounts: forever), and WinFsp flushes and purges
//!   a file's cached data when its last handle closes
//!   (`FlushAndPurgeOnCleanup`); Cleanup of a handle that changed anything
//!   then syncs the volume ([`orchardfs_vfs::FilesystemMut::sync`]). A
//!   rename syncs at once, since a rename is how programs commit a safe
//!   save. So once a program has closed a file, its data is on the disk;
//!   the cost is a sync per closed, modified file. Data of files that are
//!   still open when the drive is pulled is lost, as on any disk.
//! * [`MountHandle::close`] (and drop): asks Windows to flush cached data,
//!   removes the drive letter, stops the file system, then unmounts the
//!   volume cleanly ([`orchardfs_vfs::FilesystemMut::unmount`]).
//!   [`MountHandle::sync`] syncs without unmounting (system sleep).

pub mod names;

#[cfg(windows)]
mod fs;
#[cfg(windows)]
mod mount;

#[cfg(windows)]
pub use mount::{
    free_drive_letters, mount, mount_with_owner, mount_writable, MountError, MountHandle,
    MountOptions,
};
