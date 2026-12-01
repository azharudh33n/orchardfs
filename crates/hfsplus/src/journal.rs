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

pub(crate) const SECTOR: u64 = 512;
pub(crate) const JIB_IN_FS: u32 = 0x1;
const JIB_ON_OTHER_DEVICE: u32 = 0x2;
pub(crate) const JIB_NEED_INIT: u32 = 0x4;
pub(crate) const JOURNAL_MAGIC: u32 = 0x4A4E_4C78;
pub(crate) const ENDIAN_MAGIC: u32 = 0x1234_5678;
/// Bytes of the journal header covered by its checksum.
pub(crate) const JHDR_CHECKSUM_LEN: usize = 44;
/// Bytes of a block list header covered by its checksum.
pub(crate) const BLHDR_CHECKSUM_LEN: usize = 32;
const MAX_BLOCK_BYTES: u64 = 16 << 20;
const MAX_BLOCK_LIST: u64 = 1 << 20;
/// Largest journal (header plus circular buffer) we replay. newfs_hfs
/// makes journals of 8 to 512 MiB; anything larger is treated as hostile,
/// because replay may read the whole buffer.
pub(crate) const MAX_JOURNAL_SIZE: u64 = 1 << 30;
/// Total replay budget: the sum of the sizes of all journaled blocks
/// (killed ones included) across every block list. It is checked before
/// any block data is allocated or read, so it bounds the memory and I/O of
/// replay. A journal that needs more is not replayed (with a warning).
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

impl Overlay {
    /// The replayed sectors: `(byte offset, data)`, in offset order.
    pub(crate) fn sectors(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.sectors.iter().map(|(&s, d)| (s * SECTOR, &d[..]))
    }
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endian {
    Big,
    Little,
}

impl Endian {
    pub(crate) fn u16(self, b: &[u8], off: usize) -> Result<u16> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u16::from_be_bytes(f),
            Endian::Little => u16::from_le_bytes(f),
        })
    }
    pub(crate) fn u32(self, b: &[u8], off: usize) -> Result<u32> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u32::from_be_bytes(f),
            Endian::Little => u32::from_le_bytes(f),
        })
    }
    pub(crate) fn u64(self, b: &[u8], off: usize) -> Result<u64> {
        let f = field(b, off)?;
        Ok(match self {
            Endian::Big => u64::from_be_bytes(f),
            Endian::Little => u64::from_le_bytes(f),
        })
    }
}

impl Endian {
    pub(crate) fn put_u16(self, b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&match self {
            Endian::Big => v.to_be_bytes(),
            Endian::Little => v.to_le_bytes(),
        });
    }
    pub(crate) fn put_u32(self, b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&match self {
            Endian::Big => v.to_be_bytes(),
            Endian::Little => v.to_le_bytes(),
        });
    }
    pub(crate) fn put_u64(self, b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&match self {
            Endian::Big => v.to_be_bytes(),
            Endian::Little => v.to_le_bytes(),
        });
    }

    /// Byte order of a journal header, from its magic numbers.
    pub(crate) fn detect(hdr: &[u8]) -> Option<Self> {
        match (be_u32(hdr, 0).ok()?, be_u32(hdr, 4).ok()?) {
            (JOURNAL_MAGIC, ENDIAN_MAGIC) => Some(Endian::Big),
            (m, e) if m.swap_bytes() == JOURNAL_MAGIC && e.swap_bytes() == ENDIAN_MAGIC => {
                Some(Endian::Little)
            }
            _ => None,
        }
    }
}

/// TN1150 `calc_checksum`, over `b` with the 4-byte checksum field at
/// `cksum_off` treated as zero.
pub(crate) fn checksum(b: &[u8], cksum_off: usize) -> u32 {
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
    if size > MAX_JOURNAL_SIZE {
        return Err(corrupt(format!(
            "journal of {size} bytes is larger than the {MAX_JOURNAL_SIZE}-byte limit"
        )));
    }
    let j = Journal {
        dev: &**dev,
        base,
        size,
        jhdr_size,
    };
    let sectors = replay_lists(&j, endian, start, end, blhdr_size, dev.size(), warnings)?;
    Ok(finish(dev, sectors, warnings))
}

/// Walk the block lists from `start` to `end` and collect the replayed
/// sectors. Every size is checked against the journal and against
/// [`MAX_OVERLAY_BYTES`] before anything is allocated for it.
fn replay_lists(
    j: &Journal<'_>,
    endian: Endian,
    start: u64,
    end: u64,
    blhdr_size: u64,
    dev_size: u64,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<u64, Box<[u8; SECTOR as usize]>>> {
    let jhdr_size = j.jhdr_size;
    let buffer = j.size - jhdr_size;
    // Bytes of the circular buffer from start to end. The block lists must
    // tile exactly this distance, so replay reads at most one lap.
    let distance = if end >= start {
        end - start
    } else {
        buffer - (start - end)
    };
    let mut sectors: BTreeMap<u64, Box<[u8; SECTOR as usize]>> = BTreeMap::new();
    let mut total: u64 = 0;
    let mut walked: u64 = 0;
    let mut cur = start;
    let mut blhdr = vec![0u8; blhdr_size as usize];
    let mut lists = 0u64;
    while cur != end {
        lists += 1;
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
            || bytes_used > distance - walked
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
        // The block sizes add up to `payload`: charge it to the budget
        // before reading or allocating any block of this list.
        total += payload;
        if total > MAX_OVERLAY_BYTES {
            return Err(corrupt(format!(
                "journal replay needs more than {} MiB of memory",
                MAX_OVERLAY_BYTES >> 20
            )));
        }
        // Validate the whole block list before reading or applying any of it.
        let mut infos = Vec::with_capacity(count as usize);
        for i in 1..=count {
            let off = (16 * i) as usize;
            let bnum = endian.u64(&blhdr, off)?;
            let bsize = u64::from(endian.u32(&blhdr, off + 8)?);
            if bsize > MAX_BLOCK_BYTES {
                return Err(corrupt("journal block too large"));
            }
            let target = if bnum == u64::MAX {
                None // killed block: its data is in the stream but not replayed
            } else {
                Some(
                    bnum.checked_mul(jhdr_size)
                        .filter(|t| t % SECTOR == 0 && bsize % SECTOR == 0)
                        .filter(|t| t.checked_add(bsize).is_some_and(|e| e <= dev_size))
                        .ok_or_else(|| {
                            corrupt(format!("journal block {bnum} outside the volume"))
                        })?,
                )
            };
            infos.push((target, bsize));
        }
        let mut blocks = Vec::with_capacity(infos.len());
        let mut pos = data_pos;
        for (target, bsize) in infos {
            match target {
                Some(target) => {
                    let mut data = vec![0u8; bsize as usize];
                    pos = j.read(pos, &mut data)?;
                    blocks.push((target, data));
                }
                None => pos = j.wrap(pos + bsize),
            }
        }
        // Block lists are applied in journal order, so later writes win.
        // (TN1150 marks the last list of a transaction with binfo[0].next,
        // but newer Mac OS X journals store a sequence number there; every
        // list between start and end belongs to a complete transaction.)
        apply(&mut sectors, blocks);
        walked += bytes_used;
        cur = j.wrap(cur + bytes_used);
    }
    Ok(sectors)
}

/// The overlay for the replayed sectors, or `None` when there are none.
fn finish(
    dev: &Arc<dyn BlockDevice>,
    sectors: BTreeMap<u64, Box<[u8; SECTOR as usize]>>,
    warnings: &mut Vec<String>,
) -> Option<Overlay> {
    if sectors.is_empty() {
        return None;
    }
    warnings.push(format!(
        "journal replayed in memory ({} sectors)",
        sectors.len()
    ));
    Some(Overlay {
        inner: dev.clone(),
        sectors,
    })
}

/// Copy replayed blocks into the sector map; later writes win.
fn apply(sectors: &mut BTreeMap<u64, Box<[u8; SECTOR as usize]>>, blocks: Vec<(u64, Vec<u8>)>) {
    for (target, data) in blocks {
        for (i, chunk) in data.chunks_exact(SECTOR as usize).enumerate() {
            let mut s = Box::new([0u8; SECTOR as usize]);
            s.copy_from_slice(chunk);
            sectors.insert(target / SECTOR + i as u64, s);
        }
    }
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

    use std::sync::atomic::{AtomicU64, Ordering};

    /// Sparse device: zeros except for written ranges; counts bytes read.
    struct Sparse {
        size: u64,
        writes: Vec<(u64, Vec<u8>)>,
        read: AtomicU64,
    }

    impl BlockDevice for Sparse {
        fn size(&self) -> u64 {
            self.size
        }
        fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let end = offset + buf.len() as u64;
            if end > self.size {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.read.fetch_add(buf.len() as u64, Ordering::Relaxed);
            buf.fill(0);
            for (at, data) in &self.writes {
                let (from, to) = (offset.max(*at), end.min(at + data.len() as u64));
                if from < to {
                    buf[(from - offset) as usize..(to - offset) as usize]
                        .copy_from_slice(&data[(from - at) as usize..(to - at) as usize]);
                }
            }
            Ok(())
        }
    }

    const JBASE: u64 = 8192;
    const BLHDR: u64 = 4096;

    fn header() -> VolumeHeader {
        VolumeHeader {
            signature: crate::volume::SIG_HFSPLUS,
            attributes: crate::volume::VOLUME_JOURNALED,
            last_mounted_version: 0x4846_534A, // 'HFSJ'
            journal_info_block: 1,
            block_size: 4096,
            total_blocks: 1,
            free_blocks: 0,
            finder_info: [0; 32],
            extents_file: Default::default(),
            catalog_file: Default::default(),
            attributes_file: Default::default(),
        }
    }

    /// A device with a big-endian journal of `jsize` bytes at [`JBASE`]
    /// holding one block list of `blocks` journaled blocks of `bsize` bytes.
    fn hostile_journal(dev_size: u64, jsize: u64, blocks: u16, bsize: u32) -> Sparse {
        let mut jib = vec![0u8; 52];
        jib[0..4].copy_from_slice(&JIB_IN_FS.to_be_bytes());
        jib[36..44].copy_from_slice(&JBASE.to_be_bytes());
        jib[44..52].copy_from_slice(&jsize.to_be_bytes());

        let bytes_used = BLHDR + u64::from(blocks) * u64::from(bsize);
        let mut list = vec![0u8; BLHDR as usize];
        // Mac OS X counting: binfo[0] is included in num_blocks.
        list[2..4].copy_from_slice(&(blocks + 1).to_be_bytes());
        list[4..8].copy_from_slice(&(bytes_used as u32).to_be_bytes());
        for i in 1..=usize::from(blocks) {
            list[16 * i..16 * i + 8].copy_from_slice(&(i as u64 * 64).to_be_bytes());
            list[16 * i + 8..16 * i + 12].copy_from_slice(&bsize.to_be_bytes());
        }
        let ck = checksum(&list[..BLHDR_CHECKSUM_LEN], 8);
        list[8..12].copy_from_slice(&ck.to_be_bytes());

        let mut hdr = vec![0u8; 512];
        hdr[0..4].copy_from_slice(&JOURNAL_MAGIC.to_be_bytes());
        hdr[4..8].copy_from_slice(&ENDIAN_MAGIC.to_be_bytes());
        hdr[8..16].copy_from_slice(&SECTOR.to_be_bytes());
        hdr[16..24].copy_from_slice(&((SECTOR + bytes_used) % jsize).to_be_bytes());
        hdr[24..32].copy_from_slice(&jsize.to_be_bytes());
        hdr[32..36].copy_from_slice(&(BLHDR as u32).to_be_bytes());
        hdr[40..44].copy_from_slice(&(SECTOR as u32).to_be_bytes());
        let ck = checksum(&hdr[..JHDR_CHECKSUM_LEN], 36);
        hdr[36..40].copy_from_slice(&ck.to_be_bytes());

        Sparse {
            size: dev_size,
            writes: vec![(4096, jib), (JBASE, hdr), (JBASE + SECTOR, list)],
            read: AtomicU64::new(0),
        }
    }

    fn run(dev: Sparse) -> (bool, Vec<String>, u64) {
        let dev: Arc<Sparse> = Arc::new(dev);
        let as_dyn: Arc<dyn BlockDevice> = dev.clone();
        let mut warnings = Vec::new();
        let replayed = replay(&as_dyn, &header(), &mut warnings).is_some();
        (replayed, warnings, dev.read.load(Ordering::Relaxed))
    }

    #[test]
    fn small_valid_list_replays() {
        let (replayed, warnings, _) = run(hostile_journal(4 << 20, 1 << 20, 2, 4096));
        assert!(replayed, "{warnings:?}");
    }

    #[test]
    fn oversized_block_list_is_refused_before_reading_it() {
        // 40 blocks of 16 MiB (640 MiB) in a 1 GiB journal: over budget.
        let (replayed, warnings, read) = run(hostile_journal(2 << 30, 1 << 30, 40, 16 << 20));
        assert!(!replayed);
        assert!(
            warnings.iter().any(|w| w.contains("more than 512 MiB")),
            "{warnings:?}"
        );
        // Only the headers were read, none of the 640 MiB of block data.
        assert!(read < 64 << 10, "{read} bytes read");
    }

    #[test]
    fn oversized_journal_is_refused() {
        let (replayed, warnings, read) = run(hostile_journal(3 << 30, 2 << 30, 1, 4096));
        assert!(!replayed);
        assert!(
            warnings.iter().any(|w| w.contains("byte limit")),
            "{warnings:?}"
        );
        assert!(read < 64 << 10, "{read} bytes read");
    }

    #[test]
    fn block_list_larger_than_the_buffer_is_refused() {
        // The list claims more bytes than the circular buffer holds.
        let mut dev = hostile_journal(4 << 20, 1 << 20, 2, 4096);
        let list = &mut dev.writes[2].1;
        list[4..8].copy_from_slice(&(2u32 << 20).to_be_bytes());
        let ck = checksum(&list[..BLHDR_CHECKSUM_LEN], 8);
        list[8..12].copy_from_slice(&ck.to_be_bytes());
        let (replayed, warnings, read) = run(dev);
        assert!(!replayed);
        assert!(
            warnings.iter().any(|w| w.contains("bad sizes")),
            "{warnings:?}"
        );
        assert!(read < 64 << 10, "{read} bytes read");
    }
}
