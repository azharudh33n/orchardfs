//! `\\.\PhysicalDriveN` access (Windows only).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::sync::Mutex;

use orchardfs_vfs::{BlockDevice, WritableBlockDevice};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_STORAGE_QUERY_PROPERTY,
};
use windows::Win32::System::IO::DeviceIoControl;

use crate::aligned::{self, AlignedRead, AlignedWrite, MAX_CHUNK};

const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;
/// Highest disk number tried by [`list_disks`]. Numbers can have gaps.
const MAX_DISK_NUMBER: u32 = 64;

fn disk_path(number: u32) -> String {
    format!(r"\\.\PhysicalDrive{number}")
}

/// A physical disk opened read-only. Implements [`BlockDevice`]; reads may
/// have any offset and length (they are aligned internally).
///
/// Opening needs administrator rights.
#[derive(Debug)]
pub struct PhysicalDisk {
    file: File,
    number: u32,
    size: u64,
    sector_size: u32,
}

impl PhysicalDisk {
    /// Open `\\.\PhysicalDrive{number}` with `GENERIC_READ` and
    /// `FILE_SHARE_READ | FILE_SHARE_WRITE`.
    pub fn open(number: u32) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(disk_path(number))?;
        Self::from_file(file, number)
    }

    pub fn number(&self) -> u32 {
        self.number
    }

    /// Bytes per logical sector.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Open `\\.\PhysicalDrive{number}` for reading and writing
    /// (`GENERIC_READ | GENERIC_WRITE`, sharing read and write).
    ///
    /// Refused (`ResourceBusy`) when Windows uses a volume on the disk: a
    /// drive letter, a folder mount point or a mounted file system (see
    /// [`crate::volumes`]). Exclusive use among Orchard's own mounts is the
    /// caller's job: open one writable handle per disk, for one mount.
    ///
    /// Needs administrator rights. Never call this for a disk the user did
    /// not choose to write to.
    pub fn open_writable(number: u32) -> io::Result<WritablePhysicalDisk> {
        let busy = crate::volumes::in_use_on(number, &crate::volumes::list_volumes()?);
        if !busy.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                format!(
                    "Windows is using a volume on disk {number} ({}); \
                     it can't be opened for writing",
                    busy.join(", ")
                ),
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(disk_path(number))?;
        let disk = Self::from_file(file, number)?;
        Ok(WritablePhysicalDisk {
            disk,
            write_lock: Mutex::new(()),
        })
    }

    fn from_file(file: File, number: u32) -> io::Result<Self> {
        let (size, sector_size) = geometry(&file)?;
        if !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
            return Err(io::Error::other(format!(
                "unsupported sector size {sector_size}"
            )));
        }
        Ok(Self {
            file,
            number,
            size,
            sector_size,
        })
    }
}

/// A physical disk opened for reading and writing (see
/// [`PhysicalDisk::open_writable`]). Implements [`WritableBlockDevice`]:
/// reads and writes may have any offset and length. A write that covers a
/// sector only partly reads that sector and writes it back whole; writes
/// are serialized, so two writes into one sector never lose bytes, and
/// they reach the disk in the order they were issued. [`flush`] calls
/// `FlushFileBuffers`, which makes the disk empty its write cache.
///
/// [`flush`]: WritableBlockDevice::flush
#[derive(Debug)]
pub struct WritablePhysicalDisk {
    disk: PhysicalDisk,
    write_lock: Mutex<()>,
}

impl WritablePhysicalDisk {
    pub fn number(&self) -> u32 {
        self.disk.number
    }

    pub fn sector_size(&self) -> u32 {
        self.disk.sector_size
    }
}

impl BlockDevice for WritablePhysicalDisk {
    fn size(&self) -> u64 {
        self.disk.size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.disk.read_exact_at(offset, buf)
    }
}

impl AlignedRead for WritablePhysicalDisk {
    fn read_aligned(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.disk.read_aligned(offset, buf)
    }
}

impl AlignedWrite for WritablePhysicalDisk {
    fn write_aligned(&self, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.disk.file.seek_write(buf, offset)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n..];
            offset += n as u64;
        }
        Ok(())
    }
}

impl WritableBlockDevice for WritablePhysicalDisk {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        // A poisoned lock only means another write panicked; the disk
        // itself is still consistent sector by sector.
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        aligned::write_at(
            self,
            self.disk.sector_size as usize,
            MAX_CHUNK,
            self.disk.size,
            offset,
            buf,
        )
    }

    fn flush(&self) -> io::Result<()> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // FlushFileBuffers: on a raw disk handle, the disk driver flushes
        // the device's volatile write cache.
        self.disk.file.sync_all()
    }
}

impl AlignedRead for PhysicalDisk {
    fn read_aligned(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        // `seek_read` passes the offset in an OVERLAPPED structure, so
        // concurrent reads from several threads don't race on a file pointer.
        while !buf.is_empty() {
            let n = self.file.seek_read(buf, offset)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = &mut buf[n..];
            offset += n as u64;
        }
        Ok(())
    }
}

impl BlockDevice for PhysicalDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        aligned::read_at(
            self,
            self.sector_size as usize,
            MAX_CHUNK,
            self.size,
            offset,
            buf,
        )
    }
}

/// One physical disk, as reported by Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    /// `N` in `\\.\PhysicalDriveN`.
    pub number: u32,
    /// Vendor and product id, e.g. `"Samsung PSSD T7"`.
    pub model: String,
    pub size: u64,
    /// Removable media flag from the storage driver.
    pub removable: bool,
    /// Bus the disk is attached to, e.g. `"USB"`, `"NVMe"`, `"SATA"`.
    pub bus_type: String,
}

impl DiskInfo {
    /// USB, SD, MMC and 1394 disks, or removable media, are external.
    pub fn is_external(&self) -> bool {
        self.removable || matches!(self.bus_type.as_str(), "USB" | "SD" | "MMC" | "1394")
    }
}

/// List the physical disks. Needs no administrator rights: the disks are
/// opened without read access, which is enough to query them.
pub fn list_disks() -> io::Result<Vec<DiskInfo>> {
    let mut disks = Vec::new();
    for number in 0..MAX_DISK_NUMBER {
        let file = match OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(disk_path(number))
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let (size, _) = geometry(&file)?;
        let (model, removable, bus_type) =
            device_descriptor(&file).unwrap_or_else(|_| (String::new(), false, 0));
        disks.push(DiskInfo {
            number,
            model,
            size,
            removable,
            bus_type: bus_type_name(bus_type).to_string(),
        });
    }
    Ok(disks)
}

/// Send an IOCTL with an optional input and return the output bytes.
pub(crate) fn ioctl(
    file: &File,
    code: u32,
    input: Option<&[u8]>,
    out_len: usize,
) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; out_len];
    let mut returned = 0u32;
    let handle = HANDLE(file.as_raw_handle());
    // SAFETY: `handle` is valid while `file` is borrowed. The input and
    // output pointers and lengths describe live buffers owned by this
    // function's caller and this frame; the call is synchronous (no
    // OVERLAPPED), so the buffers outlive it.
    unsafe {
        DeviceIoControl(
            handle,
            code,
            input.map(|i| i.as_ptr().cast()),
            input.map_or(0, |i| i.len() as u32),
            Some(out.as_mut_ptr().cast()),
            out.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(io::Error::from)?;
    out.truncate(returned as usize);
    Ok(out)
}

pub(crate) fn le_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn le_u64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// `(disk size, bytes per sector)` from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`.
fn geometry(file: &File) -> io::Result<(u64, u32)> {
    // DISK_GEOMETRY_EX: DISK_GEOMETRY (24 bytes; BytesPerSector at 20),
    // then DiskSize (i64) at 24.
    let out = ioctl(file, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, 256)?;
    let bad = || io::Error::other("short IOCTL_DISK_GET_DRIVE_GEOMETRY_EX reply");
    let sector = le_u32(&out, 20).ok_or_else(bad)?;
    let size = le_u64(&out, 24).ok_or_else(bad)?;
    Ok((size, sector))
}

/// `(model, removable, bus type)` from the storage device descriptor.
fn device_descriptor(file: &File) -> io::Result<(String, bool, u32)> {
    // STORAGE_PROPERTY_QUERY: PropertyId, QueryType, AdditionalParameters.
    let mut input = [0u8; 12];
    input[0..4].copy_from_slice(&(StorageDeviceProperty.0 as u32).to_le_bytes());
    input[4..8].copy_from_slice(&(PropertyStandardQuery.0 as u32).to_le_bytes());
    let out = ioctl(file, IOCTL_STORAGE_QUERY_PROPERTY, Some(&input), 1024)?;
    Ok(parse_device_descriptor(&out))
}

/// Parse a STORAGE_DEVICE_DESCRIPTOR: RemovableMedia at 10, VendorIdOffset
/// at 12, ProductIdOffset at 16, BusType at 28. Offsets point to
/// NUL-terminated ASCII strings inside the reply (0 = absent).
fn parse_device_descriptor(b: &[u8]) -> (String, bool, u32) {
    let string_at = |field: usize| -> String {
        match le_u32(b, field) {
            Some(off) if off != 0 => b
                .get(off as usize..)
                .map(|s| {
                    String::from_utf8_lossy(s.split(|&c| c == 0).next().unwrap_or_default())
                        .trim()
                        .to_string()
                })
                .unwrap_or_default(),
            _ => String::new(),
        }
    };
    let model = [string_at(12), string_at(16)]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let removable = b.get(10).is_some_and(|&r| r != 0);
    (model, removable, le_u32(b, 28).unwrap_or(0))
}

/// Name of a STORAGE_BUS_TYPE value.
fn bus_type_name(bus: u32) -> &'static str {
    match bus {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "1394",
        5 => "SSA",
        6 => "Fibre",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "FileBackedVirtual",
        16 => "Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_device_descriptor() {
        let mut b = vec![0u8; 64];
        b[10] = 1;
        b[12..16].copy_from_slice(&40u32.to_le_bytes());
        b[16..20].copy_from_slice(&48u32.to_le_bytes());
        b[28..32].copy_from_slice(&7u32.to_le_bytes());
        b[40..46].copy_from_slice(b"ACME  ");
        b[48..58].copy_from_slice(b"Disk 9000 ");
        let (model, removable, bus) = parse_device_descriptor(&b);
        assert_eq!(model, "ACME Disk 9000");
        assert!(removable);
        assert_eq!(bus_type_name(bus), "USB");
    }

    #[test]
    fn descriptor_without_strings() {
        let (model, removable, bus) = parse_device_descriptor(&[0u8; 8]);
        assert_eq!((model.as_str(), removable, bus), ("", false, 0));
    }
}
