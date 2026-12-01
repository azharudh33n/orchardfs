//! Journal replay into memory (TN1150 "Journal").
//!
//! A dirty journal is replayed into an [`Overlay`]: a map of 512-byte
//! sectors consulted before the device. Nothing is ever written to the
//! device. When the journal cannot be trusted (unknown format, bad
//! checksums, writer not known to journal correctly) the volume is still
//! opened, without replay, and a warning explains why.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use orchardfs_vfs::{BlockDevice, Result};

use crate::bytes::{be_u32, be_u64, corrupt, dev_read, field};
use crate::volume::VolumeHeader;

const SECTOR: u64 = 512;
const JIB_IN_FS: u32 = 0x1;
const JIB_ON_OTHER_DEVICE: u32 = 0x2;
const JIB_NEED_INIT: u32 = 0x4;
const JOURNAL_MAGIC: u32 = 0x4A4E_4C78;
const ENDIAN_MAGIC: u32 = 0x1234_5678;
/// Bytes of the journal header covered by its checksum.
const JHDR_CHECKSUM_LEN: usize = 44;
/// Bytes of a block list header covered by its checksum.
const BLHDR_CHECKSUM_LEN: usize = 32;
const MAX_BLOCK_BYTES: u64 = 16 << 20;
const MAX_BLOCK_LIST: u64 = 1 << 20;
const MAX_OVERLAY_BYTES: u64 = 512 << 20;

/// `lastMountedVersion` values of implementations known to keep the journal
/// in step with the volume ('10.0' Mac OS X, 'HFSJ' journaled Mac OS X,
/// 'FSK!' and 'fsck' fsck_hfs).
const JOURNAL_AWARE: [u32; 4] = [0x3130_2E30, 0x4846_534A, 0x4653_4B21, 0x6673_636B];

/// Device view with replayed journal blocks layered on top.
pub struct Overlay {
    inner: Arc<dyn BlockDevice>,
    sectors: BTreeMap<u64, Box<[u8; SECTOR as usize]>>,
}

impl BlockDevice for Overlay {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_exact_at(offset, buf)?;
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset + buf.len() as u64; // checked by the inner read
        for (&sector, data) in self.sectors.range(offset / SECTOR..=(end - 1) / SECTOR) {
            let s_start = sector * SECTOR;
            let from = offset.max(s_start);
            let to = end.min(s_start + SECTOR);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&data[(from - s_start) as usize..(to - s_start) as usize]);
        }
        Ok(())
    }
}

/// Journal byte order (Intel Macs write the journal little-endian).
#[derive(Clone, Copy)]
enum Endian {
    Big,
    Little,
}

impl Endian {
    fn u16(self, b: &[u8], off: usize) -> Result<u16> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u16::from_be_bytes(f),
            Endian::Little => u16::from_le_bytes(f),
        })
    }
    fn u32(self, b: &[u8], off: usize) -> Result<u32> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u32::from_be_bytes(f),
            Endian::Little => u32::from_le_bytes(f),
        })
    }
    fn u64(self, b: &[u8], off: usize) -> Result<u64> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u64::from_be_bytes(f),
            Endian::Little => u64::from_le_bytes(f),
        })
    }
}

/// TN1150 `calc_checksum`, over `b` with the 4-byte checksum field at
/// `cksum_off` treated as zero.
fn checksum(b: &[u8], cksum_off: usize) -> u32 {
    let mut ck: u32 = 0;
    for (i, &byte) in b.iter().enumerate() {
        let byte = if (cksum_off..cksum_off + 4).contains(&i) {
            0
        } else {
            byte
        };
        ck = (ck << 8) ^ ck.wrapping_add(u32::from(byte));
    }
    !ck
}

/// Replay a dirty journal. Returns `None` when there is nothing to replay
/// or replay is not safe; reasons go to `warnings`.
pub fn replay(
    dev: &Arc<dyn BlockDevice>,
    vh: &VolumeHeader,
    warnings: &mut Vec<String>,
) -> Option<Overlay> {
    if !vh.journaled() {
        return None;
    }
    match try_replay(dev, vh, warnings) {
        Ok(overlay) => overlay,
        Err(e) => {
            warnings.push(format!("journal not replayed: {e}"));
            None
        }
    }
}

struct Journal<'a> {
    dev: &'a dyn BlockDevice,
    /// Volume offset of the journal header.
    base: u64,
    /// Journal size (header plus circular buffer).
    size: u64,
    /// Size of the journal header; also the sector unit of `bnum`.
    jhdr_size: u64,
}

impl Journal<'_> {
    /// Read from the circular buffer at journal offset `pos`, wrapping to
    /// `jhdr_size` at the end. Returns the offset after the data.
    fn read(&self, mut pos: u64, buf: &mut [u8]) -> Result<u64> {
        let mut done = 0usize;
        while done < buf.len() {
            if pos >= self.size {
                pos = self.jhdr_size + (pos - self.size);
            }
            let n = (self.size - pos).min((buf.len() - done) as u64) as usize;
            dev_read(self.dev, self.base + pos, &mut buf[done..done + n])?;
            done += n;
            pos += n as u64;
        }
        Ok(self.wrap(pos))
    }

    fn wrap(&self, pos: u64) -> u64 {
        if pos >= self.size {
            self.jhdr_size + (pos - self.size)
        } else {
            pos
        }
    }
}

fn try_replay(
    dev: &Arc<dyn BlockDevice>,
    vh: &VolumeHeader,
    warnings: &mut Vec<String>,
) -> Result<Option<Overlay>> {
    let bs = u64::from(vh.block_size);
    let mut jib = [0u8; 52];
    dev_read(&**dev, u64::from(vh.journal_info_block) * bs, &mut jib)?;
    let flags = be_u32(&jib, 0)?;
    if flags & JIB_NEED_INIT != 0 {
        return Ok(None);
    }
    if flags & JIB_IN_FS == 0 || flags & JIB_ON_OTHER_DEVICE != 0 {
        return Err(corrupt("journal is on another device"));
    }
    let base = be_u64(&jib, 36)?;
    let jib_size = be_u64(&jib, 44)?;

    let mut hdr = [0u8; 512];
    dev_read(&**dev, base, &mut hdr)?;
    let endian = match (be_u32(&hdr, 0)?, be_u32(&hdr, 4)?) {
        (JOURNAL_MAGIC, ENDIAN_MAGIC) => Endian::Big,
        (m, e) if m.swap_bytes() == JOURNAL_MAGIC && e.swap_bytes() == ENDIAN_MAGIC => {
            Endian::Little
        }
        _ => return Err(corrupt("unknown journal header format")),
    };
    let start = endian.u64(&hdr, 8)?;
    let end = endian.u64(&hdr, 16)?;
    let size = endian.u64(&hdr, 24)?;
    let blhdr_size = u64::from(endian.u32(&hdr, 32)?);
    let stored_ck = endian.u32(&hdr, 36)?;
    let jhdr_size = u64::from(endian.u32(&hdr, 40)?);
    if checksum(&hdr[..JHDR_CHECKSUM_LEN], 36) != stored_ck {
        return Err(corrupt("journal header checksum mismatch"));
    }
    if start == end {
        return Ok(None);
    }
    if !JOURNAL_AWARE.contains(&vh.last_mounted_version) {
        return Err(corrupt(format!(
            "journal is dirty but the volume was last mounted by 0x{:08x}, which is not known to keep the journal",
            vh.last_mounted_version
        )));
    }
    if size != jib_size {
        warnings.push(format!(
            "journal size {size} differs from journal info block size {jib_size}"
        ));
    }
    if !jhdr_size.is_power_of_two()
        || !(SECTOR..=65536).contains(&jhdr_size)
        || !(SECTOR..=MAX_BLOCK_LIST).contains(&blhdr_size)
        || size <= jhdr_size + blhdr_size
        || base.checked_add(size).is_none_or(|e| e > dev.size())
        || !(jhdr_size..size).contains(&start)
        || !(jhdr_size..size).contains(&end)
    {
        return Err(corrupt("journal header values out of range"));
    }
    let j = Journal {
        dev: &**dev,
        base,
        size,
        jhdr_size,
    };

    let mut sectors: BTreeMap<u64, Box<[u8; SECTOR as usize]>> = BTreeMap::new();
    let mut total: u64 = 0;
    let mut cur = start;
    let mut blhdr = vec![0u8; blhdr_size as usize];
    let max_lists = (size - jhdr_size) / SECTOR + 1;
    let mut lists = 0u64;
    while cur != end {
        lists += 1;
        if lists > max_lists {
            return Err(corrupt("journal block lists do not reach the end offset"));
        }
        let data_pos = j.read(cur, &mut blhdr)?;
        let num_blocks = u64::from(endian.u16(&blhdr, 2)?);
        let bytes_used = u64::from(endian.u32(&blhdr, 4)?);
        if checksum(&blhdr[..BLHDR_CHECKSUM_LEN], 8) != endian.u32(&blhdr, 8)? {
            warnings.push(format!(
                "journal replay stopped at block list {lists}: checksum mismatch"
            ));
            break;
        }
        if bytes_used < blhdr_size
            || bytes_used > size - jhdr_size
            || 16 * (num_blocks + 1) > blhdr_size
        {
            return Err(corrupt(format!("journal block list {lists} has bad sizes")));
        }
        // TN1150 says binfo[1..num_blocks]; Mac OS X counts binfo[0] in
        // num_blocks. Pick the reading whose sizes add up to bytes_used.
        let sum = |n: u64| -> Result<u64> {
            (1..=n).try_fold(0u64, |acc, i| {
                Ok(acc + u64::from(endian.u32(&blhdr, (16 * i + 8) as usize)?))
            })
        };
        let payload = bytes_used - blhdr_size;
        let count = if num_blocks > 0 && sum(num_blocks - 1)? == payload {
            num_blocks - 1
        } else if 16 * (num_blocks + 2) <= blhdr_size && sum(num_blocks)? == payload {
            num_blocks
        } else {
            return Err(corrupt(format!(
                "journal block list {lists}: block sizes do not add up"
            )));
        };
        // Validate the whole block list before applying any of it.
        let mut blocks = Vec::new();
        let mut pos = data_pos;
        for i in 1..=count {
            let off = (16 * i) as usize;
            let bnum = endian.u64(&blhdr, off)?;
            let bsize = u64::from(endian.u32(&blhdr, off + 8)?);
            if bsize > MAX_BLOCK_BYTES {
                return Err(corrupt("journal block too large"));
            }
            let mut data = vec![0u8; bsize as usize];
            pos = j.read(pos, &mut data)?;
            if bnum == u64::MAX {
                continue;
            }
            let target = bnum
                .checked_mul(jhdr_size)
                .filter(|t| t % SECTOR == 0 && bsize % SECTOR == 0)
                .filter(|t| t.checked_add(bsize).is_some_and(|e| e <= dev.size()))
                .ok_or_else(|| corrupt(format!("journal block {bnum} outside the volume")))?;
            blocks.push((target, data));
        }
        // Block lists are applied in journal order, so later writes win.
        // (TN1150 marks the last list of a transaction with binfo[0].next,
        // but newer Mac OS X journals store a sequence number there; every
        // list between start and end belongs to a complete transaction.)
        total += apply(&mut sectors, blocks);
        if total > MAX_OVERLAY_BYTES {
            return Err(corrupt("journal replay needs too much memory"));
        }
        cur = j.wrap(cur + bytes_used);
    }
    if sectors.is_empty() {
        return Ok(None);
    }
    warnings.push(format!(
        "journal replayed in memory ({} sectors)",
        sectors.len()
    ));
    Ok(Some(Overlay {
        inner: dev.clone(),
        sectors,
    }))
}

/// Copy replayed blocks into the sector map; later writes win.
fn apply(
    sectors: &mut BTreeMap<u64, Box<[u8; SECTOR as usize]>>,
    blocks: Vec<(u64, Vec<u8>)>,
) -> u64 {
    let mut bytes = 0;
    for (target, data) in blocks {
        for (i, chunk) in data.chunks_exact(SECTOR as usize).enumerate() {
            let mut s = Box::new([0u8; SECTOR as usize]);
            s.copy_from_slice(chunk);
            sectors.insert(target / SECTOR + i as u64, s);
        }
        bytes += data.len() as u64;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_matches_reference_algorithm() {
        // Reference: TN1150 calc_checksum on a small buffer, computed by hand
        // with 32-bit wrapping arithmetic.
        let mut ck: i32 = 0;
        for &b in b"abc" {
            ck = (ck.wrapping_shl(8)) ^ ck.wrapping_add(i32::from(b));
        }
        assert_eq!(checksum(b"abc\0\0\0\0", 3), !(ck as u32));
    }
}
