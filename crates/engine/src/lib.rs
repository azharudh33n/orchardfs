//! Open every Mac volume on a device.
//!
//! [`open_volumes`] scans a [`BlockDevice`] (whole disk, partition or disk
//! image) with `orchardfs_partition::scan`, opens each HFS+/HFSX volume and
//! every volume of each APFS container, and returns one [`OpenedVolume`] per
//! volume. A volume that cannot be opened is still listed, with
//! [`OpenedVolume::unavailable_reason`] set, so one bad volume never hides
//! the others.
//!
//! [`open_image`] opens a disk image file (`.img`, `.iso`, raw or UDRW
//! `.dmg`) as a [`BlockDevice`].
//!
//! Writing: [`open_volume_writable`] opens one HFS+/HFSX volume of a
//! [`WritableBlockDevice`] as a [`FilesystemMut`]. Each volume found by
//! [`open_volumes`] carries [`OpenedVolume::write_refusal`], the reason it
//! can't be written (APFS: [`APFS_WRITE_REFUSAL`]). [`open_image_rw`]
//! opens a disk image file for writing.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use orchardfs_apfs::Container;
use orchardfs_hfsplus::HfsPlus;
use orchardfs_partition::{FoundVolume, VolumeKind};
use orchardfs_vfs::{
    BlockDevice, FileDevice, Filesystem, FilesystemMut, SubDevice, WritableBlockDevice,
};

/// [`OpenedVolume::write_refusal`] of every APFS volume.
pub const APFS_WRITE_REFUSAL: &str = "APFS writing is not supported yet";

pub use orchardfs_vfs::FsType;

/// One volume found on a device.
#[derive(Clone)]
pub struct OpenedVolume {
    /// Position on the device: `p<N>` for an HFS+ partition (N counts the
    /// Mac volumes found on the device, from 1) or `p<N>/v<I>` for volume
    /// slot `I` of the APFS container in partition `N`. A caller prefixes
    /// its own disk id, e.g. `disk3/p2/v0`.
    pub id_suffix: String,
    /// Volume name (label), or the partition name if the volume can't be read.
    pub name: String,
    pub fs_type: FsType,
    /// Volume size in bytes. APFS volumes share their container, so this is
    /// the container size.
    pub size: u64,
    /// Free bytes (for APFS: free in the container).
    pub free: u64,
    pub encrypted: bool,
    /// The open filesystem, `None` when unavailable.
    pub fs: Option<Arc<dyn Filesystem>>,
    /// Why the volume can't be opened (encrypted, unsupported, corrupt).
    pub unavailable_reason: Option<String>,
    /// Why the volume can't be mounted with write access, or `None` when
    /// [`open_volume_writable`] may be tried. Always set for APFS and for
    /// volumes that can't be opened.
    pub write_refusal: Option<String>,
}

impl fmt::Debug for OpenedVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedVolume")
            .field("id_suffix", &self.id_suffix)
            .field("name", &self.name)
            .field("fs_type", &self.fs_type)
            .field("size", &self.size)
            .field("free", &self.free)
            .field("encrypted", &self.encrypted)
            .field("open", &self.fs.is_some())
            .field("unavailable_reason", &self.unavailable_reason)
            .field("write_refusal", &self.write_refusal)
            .finish()
    }
}

/// Short lowercase name of a filesystem type: `hfsplus`, `hfsx` or `apfs`.
pub fn fs_type_name(t: FsType) -> &'static str {
    match t {
        FsType::HfsPlus => "hfsplus",
        FsType::Hfsx => "hfsx",
        FsType::Apfs => "apfs",
    }
}

/// Scan `dev` and open every Mac volume on it.
///
/// Returns an error only when the device itself can't be scanned (for
/// example, an I/O error reading the partition table).
pub fn open_volumes(dev: Arc<dyn BlockDevice>) -> io::Result<Vec<OpenedVolume>> {
    let found = orchardfs_partition::scan(&*dev)?;
    let mut out = Vec::new();
    for (i, part) in found.iter().enumerate() {
        let id = format!("p{}", i + 1);
        match SubDevice::new(dev.clone(), part.offset, part.len) {
            Ok(sub) => {
                let sub: Arc<dyn BlockDevice> = Arc::new(sub);
                match part.kind {
                    VolumeKind::HfsPlus | VolumeKind::Hfsx => out.push(open_hfs(id, part, sub)),
                    VolumeKind::ApfsContainer => out.extend(open_apfs(id, part, sub)),
                }
            }
            Err(e) => out.push(unavailable(
                id,
                part,
                format!("partition outside the device: {e}"),
            )),
        }
    }
    Ok(out)
}

fn partition_label(part: &FoundVolume) -> String {
    match part.partition_name.as_deref() {
        Some(n) if !n.trim().is_empty() => n.to_string(),
        _ => "Untitled".to_string(),
    }
}

fn kind_fs_type(kind: VolumeKind) -> FsType {
    match kind {
        VolumeKind::HfsPlus => FsType::HfsPlus,
        VolumeKind::Hfsx => FsType::Hfsx,
        VolumeKind::ApfsContainer => FsType::Apfs,
    }
}

fn unavailable(id_suffix: String, part: &FoundVolume, reason: String) -> OpenedVolume {
    OpenedVolume {
        id_suffix,
        name: partition_label(part),
        fs_type: kind_fs_type(part.kind),
        size: part.len,
        free: 0,
        encrypted: false,
        fs: None,
        write_refusal: Some(match part.kind {
            VolumeKind::ApfsContainer => APFS_WRITE_REFUSAL.into(),
            _ => "the volume can't be read".into(),
        }),
        unavailable_reason: Some(reason),
    }
}

fn open_hfs(id_suffix: String, part: &FoundVolume, dev: Arc<dyn BlockDevice>) -> OpenedVolume {
    match HfsPlus::open(dev.clone()) {
        Ok(fs) => {
            let info = fs.volume_info();
            // The writer's own rules (dirty journal, wrapper volume, Time
            // Machine, nearly full, ...).
            let write_refusal = orchardfs_hfsplus::write_refusal(dev);
            OpenedVolume {
                write_refusal,
                id_suffix,
                name: if info.label.is_empty() {
                    partition_label(part)
                } else {
                    info.label
                },
                fs_type: info.fs_type,
                size: info.total_bytes,
                free: info.free_bytes,
                encrypted: false,
                fs: Some(Arc::new(fs)),
                unavailable_reason: None,
            }
        }
        Err(e) => unavailable(id_suffix, part, format!("cannot open HFS+ volume: {e}")),
    }
}

fn open_apfs(
    id_suffix: String,
    part: &FoundVolume,
    dev: Arc<dyn BlockDevice>,
) -> Vec<OpenedVolume> {
    let container = match Container::open(dev) {
        Ok(c) => c,
        Err(e) => {
            return vec![unavailable(
                id_suffix,
                part,
                format!("cannot open APFS container: {e}"),
            )]
        }
    };
    let volumes = container.volumes();
    if volumes.is_empty() {
        return vec![unavailable(
            id_suffix,
            part,
            "APFS container has no readable volumes".into(),
        )];
    }
    let (total, free) = (container.total_bytes(), container.free_bytes());
    volumes
        .into_iter()
        .map(|v| {
            let mut vol = OpenedVolume {
                id_suffix: format!("{id_suffix}/v{}", v.index),
                name: v.name.clone(),
                fs_type: FsType::Apfs,
                size: total,
                free,
                encrypted: v.encrypted,
                fs: None,
                unavailable_reason: None,
                write_refusal: Some(APFS_WRITE_REFUSAL.into()),
            };
            match container.open_volume(v.index) {
                Ok(fs) => vol.fs = Some(Arc::new(fs)),
                Err(_) if v.encrypted => {
                    vol.unavailable_reason = Some(LOCKED_REASON.into());
                }
                Err(e) => vol.unavailable_reason = Some(format!("cannot open APFS volume: {e}")),
            }
            vol
        })
        .collect()
}

/// `unavailable_reason` of an encrypted volume that needs [`unlock`].
pub const LOCKED_REASON: &str = "encrypted volume: password required";

impl OpenedVolume {
    /// True for an encrypted volume that can be opened with [`unlock`].
    pub fn is_locked(&self) -> bool {
        self.encrypted
            && self.fs.is_none()
            && self.unavailable_reason.as_deref() == Some(LOCKED_REASON)
    }
}

/// Why [`unlock`] failed.
#[derive(Debug)]
pub enum UnlockError {
    WrongPassword,
    Other(String),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnlockError::WrongPassword => f.write_str("wrong password"),
            UnlockError::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for UnlockError {}

/// Open the encrypted APFS volume `id_suffix` (as returned by
/// [`open_volumes`], e.g. `p1/v0`) on `dev` with `password`.
pub fn unlock(
    dev: Arc<dyn BlockDevice>,
    id_suffix: &str,
    password: &str,
) -> Result<Arc<dyn Filesystem>, UnlockError> {
    let other = |m: String| UnlockError::Other(m);
    let (part_no, slot) = id_suffix
        .strip_prefix('p')
        .and_then(|rest| rest.split_once("/v"))
        .and_then(|(p, v)| Some((p.parse::<usize>().ok()?, v.parse::<usize>().ok()?)))
        .ok_or_else(|| other(format!("not an APFS volume id: {id_suffix}")))?;
    let found = orchardfs_partition::scan(&*dev).map_err(|e| other(e.to_string()))?;
    let part = part_no
        .checked_sub(1)
        .and_then(|i| found.get(i))
        .filter(|p| p.kind == VolumeKind::ApfsContainer)
        .ok_or_else(|| other(format!("no APFS container at {id_suffix}")))?;
    let sub = SubDevice::new(dev, part.offset, part.len).map_err(|e| other(e.to_string()))?;
    let container = Container::open(Arc::new(sub)).map_err(|e| other(e.to_string()))?;
    match container.open_encrypted_volume(slot, password) {
        Ok(fs) => Ok(Arc::new(fs)),
        Err(e) if orchardfs_apfs::is_wrong_password(&e) => Err(UnlockError::WrongPassword),
        Err(e) => Err(other(format!("cannot unlock volume: {e}"))),
    }
}

/// Size of a UDIF (`.dmg`) trailer.
const KOLY_SIZE: u64 = 512;

/// Open a disk image file.
///
/// A file that ends in a UDIF trailer (`koly`, as written by `hdiutil` for
/// `.dmg` files) is narrowed to its data fork. For a read/write (UDRW) image
/// the data fork is the raw disk. Compressed (UDZO, ULFO, ...) and sparse
/// images are not decoded: no volumes will be found on them.
pub fn open_image(path: &Path) -> io::Result<Arc<dyn BlockDevice>> {
    let file = FileDevice::open(path)?;
    if let Some((offset, len)) = udif_range(&file)? {
        return Ok(Arc::new(SubDevice::new(file, offset, len)?));
    }
    Ok(Arc::new(file))
}

/// [`open_image`] for reading and writing. The file's size never changes;
/// a UDIF trailer is never written (only its data fork is exposed).
pub fn open_image_rw(path: &Path) -> io::Result<Arc<dyn WritableBlockDevice>> {
    let file = FileDevice::open_rw(path)?;
    if let Some((offset, len)) = udif_range(&file)? {
        return Ok(Arc::new(SubDevice::new(file, offset, len)?));
    }
    Ok(Arc::new(file))
}

/// Data fork of a file that ends in a valid UDIF trailer.
fn udif_range(file: &dyn BlockDevice) -> io::Result<Option<(u64, u64)>> {
    let size = file.size();
    if size < KOLY_SIZE * 2 {
        return Ok(None);
    }
    let mut koly = [0u8; KOLY_SIZE as usize];
    file.read_exact_at(size - KOLY_SIZE, &mut koly)?;
    Ok(udif_data_fork(&koly, size - KOLY_SIZE))
}

/// Opens an HFS+/HFSX volume for writing, given its partition.
type HfsWriterFn<'a> =
    dyn Fn(Arc<dyn WritableBlockDevice>) -> Result<Arc<dyn FilesystemMut>, String> + 'a;

/// Open volume `id_suffix` (as returned by [`open_volumes`], e.g. `p2`) of
/// `dev` with write access. HFS+ and HFSX only; the writer itself refuses
/// volumes with features it does not support. APFS volumes are refused
/// with [`APFS_WRITE_REFUSAL`].
///
/// The caller must make sure nothing else writes to `dev` (one writable
/// mount per disk) and must call [`FilesystemMut::unmount`] when done.
pub fn open_volume_writable(
    dev: Arc<dyn WritableBlockDevice>,
    id_suffix: &str,
) -> Result<Arc<dyn FilesystemMut>, String> {
    open_writable_with(dev, id_suffix, &open_hfs_writable)
}

/// The HFS+ writer. A refusal is its reason alone.
fn open_hfs_writable(dev: Arc<dyn WritableBlockDevice>) -> Result<Arc<dyn FilesystemMut>, String> {
    match HfsPlus::open_writable(dev) {
        Ok(fs) => Ok(Arc::new(fs)),
        Err(orchardfs_vfs::Error::ReadOnly(reason)) => Err(reason),
        Err(e) => Err(e.to_string()),
    }
}

fn open_writable_with(
    dev: Arc<dyn WritableBlockDevice>,
    id_suffix: &str,
    hfs: &HfsWriterFn<'_>,
) -> Result<Arc<dyn FilesystemMut>, String> {
    let (part, slot) = match id_suffix.split_once('/') {
        Some((p, v)) => (p, Some(v)),
        None => (id_suffix, None),
    };
    let index = part
        .strip_prefix('p')
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|n| n.checked_sub(1))
        .ok_or_else(|| format!("not a volume id: {id_suffix}"))?;
    let found = orchardfs_partition::scan(&*dev).map_err(|e| e.to_string())?;
    let part = found
        .get(index)
        .ok_or_else(|| format!("no volume {id_suffix} on this device"))?;
    match (part.kind, slot) {
        (VolumeKind::ApfsContainer, _) => Err(APFS_WRITE_REFUSAL.into()),
        (VolumeKind::HfsPlus | VolumeKind::Hfsx, None) => {
            let sub = SubDevice::new(dev, part.offset, part.len).map_err(|e| e.to_string())?;
            hfs(Arc::new(sub))
        }
        (_, Some(_)) => Err(format!("no volume {id_suffix} on this device")),
    }
}

/// Data fork range from a UDIF trailer, if the trailer is valid.
fn udif_data_fork(koly: &[u8; KOLY_SIZE as usize], trailer_offset: u64) -> Option<(u64, u64)> {
    let be32 = |o: usize| u32::from_be_bytes([koly[o], koly[o + 1], koly[o + 2], koly[o + 3]]);
    let be64 = |o: usize| (u64::from(be32(o)) << 32) | u64::from(be32(o + 4));
    if &koly[0..4] != b"koly" || be32(8) != KOLY_SIZE as u32 {
        return None;
    }
    let (offset, len) = (be64(0x18), be64(0x20));
    match offset.checked_add(len) {
        Some(end) if len > 0 && end <= trailer_offset => Some((offset, len)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchardfs_partition::{GPT_APFS, GPT_HFS_PLUS};

    struct Mem(Vec<u8>);
    impl BlockDevice for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = usize::try_from(offset).map_err(|_| io::ErrorKind::UnexpectedEof)?;
            let src = self
                .0
                .get(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    const MIB: usize = 1 << 20;

    /// Partition type GUID and a function that writes the volume signature.
    type Part = ([u8; 16], fn(&mut [u8]));

    /// GPT disk with one 2 MiB partition per entry.
    fn gpt_disk(parts: &[Part]) -> Vec<u8> {
        let mut d = vec![0u8; (2 + 2 * parts.len()) * MIB];
        d[510] = 0x55;
        d[511] = 0xAA;
        d[512..520].copy_from_slice(b"EFI PART");
        d[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        d[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        d[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        for (i, (guid, magic)) in parts.iter().enumerate() {
            let e = 1024 + i * 128;
            let first = 2048 + 4096 * i as u64;
            d[e..e + 16].copy_from_slice(guid);
            d[e + 32..e + 40].copy_from_slice(&first.to_le_bytes());
            d[e + 40..e + 48].copy_from_slice(&(first + 4095).to_le_bytes());
            for (j, u) in format!("Part{i}").encode_utf16().enumerate() {
                d[e + 56 + j * 2..e + 58 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
            let start = first as usize * 512;
            magic(&mut d[start..start + 2 * MIB]);
        }
        d
    }

    #[test]
    fn broken_volumes_are_listed_and_do_not_hide_others() {
        let disk = gpt_disk(&[
            (GPT_HFS_PLUS, |v| v[1024..1026].copy_from_slice(b"H+")),
            (GPT_APFS, |v| v[32..36].copy_from_slice(b"NXSB")),
            (GPT_HFS_PLUS, |v| v[1024..1026].copy_from_slice(b"HX")),
        ]);
        let vols = open_volumes(Arc::new(Mem(disk))).unwrap();
        let ids: Vec<_> = vols.iter().map(|v| v.id_suffix.as_str()).collect();
        assert_eq!(ids, ["p1", "p2", "p3"]);
        let types: Vec<_> = vols.iter().map(|v| v.fs_type).collect();
        assert_eq!(types, [FsType::HfsPlus, FsType::Apfs, FsType::Hfsx]);
        for (i, v) in vols.iter().enumerate() {
            assert!(v.fs.is_none());
            assert_eq!(v.name, format!("Part{i}"));
            assert_eq!(v.size, 2 * MIB as u64);
            assert!(v.unavailable_reason.is_some(), "{v:?}");
        }
        assert!(vols[1]
            .unavailable_reason
            .as_ref()
            .unwrap()
            .contains("APFS container"));
    }

    /// Writable in-memory device.
    struct MemRw(std::sync::Mutex<Vec<u8>>);
    impl BlockDevice for MemRw {
        fn size(&self) -> u64 {
            self.0.lock().unwrap().len() as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            Mem(self.0.lock().unwrap().clone()).read_exact_at(offset, buf)
        }
    }
    impl WritableBlockDevice for MemRw {
        fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
            let mut d = self.0.lock().unwrap();
            let o = offset as usize;
            d.get_mut(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn writable_open_is_hfs_only_and_sees_only_its_partition() {
        let disk = gpt_disk(&[
            (GPT_APFS, |v| v[32..36].copy_from_slice(b"NXSB")),
            (GPT_HFS_PLUS, |v| v[1024..1026].copy_from_slice(b"H+")),
        ]);
        let dev: Arc<dyn WritableBlockDevice> = Arc::new(MemRw(std::sync::Mutex::new(disk)));
        let seen = std::sync::Mutex::new(None);
        let writer = |d: Arc<dyn WritableBlockDevice>| {
            // The writer gets the partition only: offset 0 is its start.
            let mut sig = [0u8; 2];
            d.read_exact_at(1024, &mut sig).unwrap();
            d.write_all_at(0, b"W").unwrap();
            *seen.lock().unwrap() = Some((d.size(), sig));
            Err::<Arc<dyn FilesystemMut>, _>("test writer".to_string())
        };
        let err = |id: &str| open_writable_with(dev.clone(), id, &writer).err().unwrap();
        assert_eq!(err("p2"), "test writer");
        assert_eq!(seen.lock().unwrap().take(), Some((2 * MIB as u64, *b"H+")));
        // The write landed at the partition start (LBA 2048 + 4096).
        let mut b = [0u8; 1];
        dev.read_exact_at((2048 + 4096) * 512, &mut b).unwrap();
        assert_eq!(&b, b"W");

        assert_eq!(err("p1"), APFS_WRITE_REFUSAL);
        assert_eq!(err("p1/v0"), APFS_WRITE_REFUSAL);
        assert!(err("p3").contains("no volume"));
        assert!(err("p2/v0").contains("no volume"));
        assert!(err("p0").contains("not a volume id"));
        assert!(err("disk3").contains("not a volume id"));
        assert!(seen.lock().unwrap().is_none(), "writer not called again");

        // APFS volumes carry the refusal in the listing too.
        let vols = open_volumes(dev.clone()).unwrap();
        assert_eq!(vols[0].write_refusal.as_deref(), Some(APFS_WRITE_REFUSAL));
        assert!(vols[1].write_refusal.is_some(), "unreadable HFS+");
    }

    #[test]
    fn writable_image_keeps_its_size() {
        let path = std::env::temp_dir().join(format!("orchard-engine-rw-{}", std::process::id()));
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let dev = open_image_rw(&path).unwrap();
        dev.write_all_at(4000, &[1; 96]).unwrap();
        assert!(dev.write_all_at(4000, &[1; 97]).is_err());
        dev.flush().unwrap();
        drop(dev);
        let data = std::fs::read(&path).unwrap();
        assert_eq!(data.len(), 4096);
        assert!(data[4000..].iter().all(|&b| b == 1));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn empty_device_has_no_volumes() {
        assert!(open_volumes(Arc::new(Mem(vec![0; MIB])))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn udif_trailer_selects_data_fork() {
        let mut koly = [0u8; 512];
        koly[0..4].copy_from_slice(b"koly");
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        koly[0x18..0x20].copy_from_slice(&0u64.to_be_bytes());
        koly[0x20..0x28].copy_from_slice(&4096u64.to_be_bytes());
        assert_eq!(udif_data_fork(&koly, 8192), Some((0, 4096)));
        assert_eq!(udif_data_fork(&koly, 2048), None);
        koly[0] = b'x';
        assert_eq!(udif_data_fork(&koly, 8192), None);
    }

    #[test]
    fn open_image_strips_udif_trailer() {
        let dir = std::env::temp_dir().join(format!("orchard-engine-udif-{}", std::process::id()));
        let mut data = vec![7u8; 4096];
        let mut koly = [0u8; 512];
        koly[0..4].copy_from_slice(b"koly");
        koly[8..12].copy_from_slice(&512u32.to_be_bytes());
        koly[0x20..0x28].copy_from_slice(&4096u64.to_be_bytes());
        data.extend_from_slice(&[9u8; 100]);
        data.extend_from_slice(&koly);
        std::fs::write(&dir, &data).unwrap();
        let dev = open_image(&dir).unwrap();
        assert_eq!(dev.size(), 4096);
        std::fs::remove_file(&dir).unwrap();
    }
}
