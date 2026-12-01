//! Find Mac volumes on a disk or disk image.
//!
//! Supports GUID Partition Table (512 and 4096 byte sectors), Apple Partition
//! Map, MBR type `0xAF`, and bare volumes with no partition table. Every
//! candidate is confirmed by its on-disk signature, so a mislabeled partition
//! type does not hide a volume.

use std::io;

use orchardfs_vfs::BlockDevice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    HfsPlus,
    Hfsx,
    /// APFS container. One container holds one or more volumes.
    ApfsContainer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Gpt,
    ApplePartitionMap,
    Mbr,
    /// No partition table: the volume starts at byte 0.
    Bare,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundVolume {
    /// Byte offset of the volume on the device.
    pub offset: u64,
    /// Length of the volume in bytes.
    pub len: u64,
    pub kind: VolumeKind,
    pub scheme: Scheme,
    /// Partition name from the partition table, if any.
    pub partition_name: Option<String>,
}

/// GPT type GUID for HFS+ (48465300-0000-11AA-AA11-00306543ECAC), on-disk byte order.
pub const GPT_HFS_PLUS: [u8; 16] = guid_bytes(
    0x4846_5300,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);
/// GPT type GUID for APFS (7C3457EF-0000-11AA-AA11-00306543ECAC), on-disk byte order.
pub const GPT_APFS: [u8; 16] = guid_bytes(
    0x7C34_57EF,
    0x0000,
    0x11AA,
    [0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC],
);

const fn guid_bytes(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

/// Scan a whole device and return every Mac volume found.
pub fn scan(dev: &dyn BlockDevice) -> io::Result<Vec<FoundVolume>> {
    for sector in [512u64, 4096] {
        if let Some(found) = scan_gpt(dev, sector)? {
            return Ok(found);
        }
    }
    if let Some(found) = scan_apm(dev)? {
        return Ok(found);
    }
    if let Some(found) = scan_mbr(dev)? {
        return Ok(found);
    }
    Ok(probe(dev, 0, dev.size())?
        .map(|(offset, len, kind)| FoundVolume {
            offset,
            len,
            kind,
            scheme: Scheme::Bare,
            partition_name: None,
        })
        .into_iter()
        .collect())
}

/// Check the signature of the range `[offset, offset + len)`.
///
/// Returns the real volume range and kind. For an HFS+ volume wrapped in a
/// classic HFS volume, the returned range is the embedded HFS+ volume.
pub fn probe(
    dev: &dyn BlockDevice,
    offset: u64,
    len: u64,
) -> io::Result<Option<(u64, u64, VolumeKind)>> {
    if len < 4096 || offset.checked_add(len).is_none_or(|end| end > dev.size()) {
        return Ok(None);
    }
    // APFS: object header is 32 bytes, then magic "NXSB".
    let mut b = [0u8; 4];
    dev.read_exact_at(offset + 32, &mut b)?;
    if &b == b"NXSB" {
        return Ok(Some((offset, len, VolumeKind::ApfsContainer)));
    }
    // HFS+ / HFSX / HFS wrapper: volume header at byte 1024.
    let mut hdr = [0u8; 512];
    dev.read_exact_at(offset + 1024, &mut hdr)?;
    match &hdr[0..2] {
        b"H+" => Ok(Some((offset, len, VolumeKind::HfsPlus))),
        b"HX" => Ok(Some((offset, len, VolumeKind::Hfsx))),
        b"BD" => probe_hfs_wrapper(dev, offset, len, &hdr),
        _ => Ok(None),
    }
}

/// Classic HFS Master Directory Block that embeds an HFS+ volume.
fn probe_hfs_wrapper(
    dev: &dyn BlockDevice,
    offset: u64,
    len: u64,
    mdb: &[u8],
) -> io::Result<Option<(u64, u64, VolumeKind)>> {
    if be16(mdb, 0x7C) != u16::from_be_bytes(*b"H+") {
        return Ok(None);
    }
    let alloc_block_size = u64::from(be32(mdb, 0x14));
    let first_alloc_sector = u64::from(be16(mdb, 0x1C));
    let start_block = u64::from(be16(mdb, 0x7E));
    let block_count = u64::from(be16(mdb, 0x80));
    let inner_off = first_alloc_sector * 512 + start_block * alloc_block_size;
    let inner_len = block_count * alloc_block_size;
    if inner_off.checked_add(inner_len).is_none_or(|end| end > len) {
        return Ok(None);
    }
    Ok(probe(dev, offset + inner_off, inner_len)?
        .filter(|(_, _, k)| *k != VolumeKind::ApfsContainer))
}

fn scan_gpt(dev: &dyn BlockDevice, sector: u64) -> io::Result<Option<Vec<FoundVolume>>> {
    if dev.size() < sector * 34 {
        return Ok(None);
    }
    let mut hdr = vec![0u8; 92];
    dev.read_exact_at(sector, &mut hdr)?;
    if &hdr[0..8] != b"EFI PART" {
        return Ok(None);
    }
    let entries_lba = le64(&hdr, 72);
    let count = le32(&hdr, 80).min(1024) as u64;
    let entry_size = u64::from(le32(&hdr, 84));
    if !(128..=4096).contains(&entry_size) {
        return Ok(None);
    }
    let mut table = vec![0u8; (count * entry_size) as usize];
    let table_off = entries_lba.saturating_mul(sector);
    if table_off
        .checked_add(table.len() as u64)
        .is_none_or(|end| end > dev.size())
    {
        return Ok(None);
    }
    dev.read_exact_at(table_off, &mut table)?;

    let mut found = Vec::new();
    for entry in table.chunks_exact(entry_size as usize) {
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = le64(entry, 32);
        let last = le64(entry, 40);
        if last < first {
            continue;
        }
        let (Some(off), Some(len)) = (
            first.checked_mul(sector),
            (last - first + 1).checked_mul(sector),
        ) else {
            continue;
        };
        let name = utf16_name(&entry[56..128]);
        if let Some((offset, len, kind)) = probe(dev, off, len)? {
            found.push(FoundVolume {
                offset,
                len,
                kind,
                scheme: Scheme::Gpt,
                partition_name: Some(name),
            });
        }
    }
    Ok(Some(found))
}

fn scan_apm(dev: &dyn BlockDevice) -> io::Result<Option<Vec<FoundVolume>>> {
    let mut ddm = [0u8; 512];
    if dev.size() < 4096 {
        return Ok(None);
    }
    dev.read_exact_at(0, &mut ddm)?;
    if &ddm[0..2] != b"ER" {
        return Ok(None);
    }
    let block = u64::from(be16(&ddm, 2)).max(512);
    let mut entry = [0u8; 512];
    dev.read_exact_at(block, &mut entry)?;
    if &entry[0..2] != b"PM" {
        return Ok(None);
    }
    let count = u64::from(be32(&entry, 4)).min(256);
    let mut found = Vec::new();
    for i in 1..=count {
        if block * (i + 1) > dev.size() {
            break;
        }
        dev.read_exact_at(block * i, &mut entry)?;
        if &entry[0..2] != b"PM" {
            break;
        }
        let off = u64::from(be32(&entry, 8)) * block;
        let len = u64::from(be32(&entry, 12)) * block;
        let name = ascii_name(&entry[16..48]);
        if let Some((offset, len, kind)) = probe(dev, off, len)? {
            found.push(FoundVolume {
                offset,
                len,
                kind,
                scheme: Scheme::ApplePartitionMap,
                partition_name: Some(name),
            });
        }
    }
    Ok(Some(found))
}

fn scan_mbr(dev: &dyn BlockDevice) -> io::Result<Option<Vec<FoundVolume>>> {
    let mut mbr = [0u8; 512];
    dev.read_exact_at(0, &mut mbr)?;
    if mbr[510..512] != [0x55, 0xAA] {
        return Ok(None);
    }
    let mut found = Vec::new();
    let mut any = false;
    for i in 0..4 {
        let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
        let kind = e[4];
        let start = u64::from(le32(e, 8)) * 512;
        let len = u64::from(le32(e, 12)) * 512;
        if kind == 0 || len == 0 {
            continue;
        }
        any = true;
        if let Some((offset, len, kind)) = probe(dev, start, len)? {
            found.push(FoundVolume {
                offset,
                len,
                kind,
                scheme: Scheme::Mbr,
                partition_name: None,
            });
        }
    }
    Ok(any.then_some(found))
}

fn utf16_name(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn ascii_name(b: &[u8]) -> String {
    b.iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as char)
        .collect()
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl BlockDevice for Mem {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let o = offset as usize;
            let src = self
                .0
                .get(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    const MIB: usize = 1 << 20;

    fn gpt_disk(type_guid: [u8; 16], volume_magic: impl Fn(&mut [u8])) -> Mem {
        let mut d = vec![0u8; 4 * MIB];
        d[510] = 0x55;
        d[511] = 0xAA;
        d[512..520].copy_from_slice(b"EFI PART");
        d[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        d[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        d[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        let e = 1024;
        d[e..e + 16].copy_from_slice(&type_guid);
        d[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
        d[e + 40..e + 48].copy_from_slice(&(8191u64).to_le_bytes());
        for (i, u) in "Mac".encode_utf16().enumerate() {
            d[e + 56 + i * 2..e + 58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        volume_magic(&mut d[2048 * 512..]);
        Mem(d)
    }

    #[test]
    fn guid_constants_match_spec_byte_order() {
        assert_eq!(GPT_APFS[..4], [0xEF, 0x57, 0x34, 0x7C]);
        assert_eq!(GPT_HFS_PLUS[..4], [0x00, 0x53, 0x46, 0x48]);
    }

    #[test]
    fn finds_apfs_on_gpt() {
        let disk = gpt_disk(GPT_APFS, |v| v[32..36].copy_from_slice(b"NXSB"));
        let found = scan(&disk).unwrap();
        assert_eq!(
            found,
            vec![FoundVolume {
                offset: 2048 * 512,
                len: 6144 * 512,
                kind: VolumeKind::ApfsContainer,
                scheme: Scheme::Gpt,
                partition_name: Some("Mac".into()),
            }]
        );
    }

    #[test]
    fn finds_hfsx_on_gpt_even_with_wrong_type() {
        let disk = gpt_disk([7; 16], |v| v[1024..1026].copy_from_slice(b"HX"));
        let found = scan(&disk).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, VolumeKind::Hfsx);
    }

    #[test]
    fn finds_bare_hfs_plus() {
        let mut d = vec![0u8; MIB];
        d[1024..1026].copy_from_slice(b"H+");
        let found = scan(&Mem(d)).unwrap();
        assert_eq!(found[0].scheme, Scheme::Bare);
        assert_eq!(found[0].kind, VolumeKind::HfsPlus);
    }

    #[test]
    fn finds_hfs_plus_on_apm() {
        let mut d = vec![0u8; 4 * MIB];
        d[0..2].copy_from_slice(b"ER");
        d[2..4].copy_from_slice(&512u16.to_be_bytes());
        for (i, (start, count)) in [(1u32, 2u32), (64, 4096)].iter().enumerate() {
            let e = 512 * (i + 1);
            d[e..e + 2].copy_from_slice(b"PM");
            d[e + 4..e + 8].copy_from_slice(&2u32.to_be_bytes());
            d[e + 8..e + 12].copy_from_slice(&start.to_be_bytes());
            d[e + 12..e + 16].copy_from_slice(&count.to_be_bytes());
            d[e + 16..e + 26].copy_from_slice(b"untitled\0\0");
        }
        d[64 * 512 + 1024..64 * 512 + 1026].copy_from_slice(b"H+");
        let found = scan(&Mem(d)).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].offset, 64 * 512);
        assert_eq!(found[0].scheme, Scheme::ApplePartitionMap);
        assert_eq!(found[0].partition_name.as_deref(), Some("untitled"));
    }

    #[test]
    fn empty_disk_has_no_volumes() {
        assert!(scan(&Mem(vec![0u8; MIB])).unwrap().is_empty());
    }
}
