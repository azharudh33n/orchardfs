//! Journal writer: the mirror of [`crate::journal`]'s replay, in Apple's
//! transaction format (`org/research/hfs-write.md`, "journal mode").
//!
//! The journal is always empty (`start == end`) between commits. One
//! commit writes one transaction:
//!
//! 1. block lists + blocks at `end` (file data was written before);
//!    **flush**;
//! 2. journal header with the new `end` and `sequence_num`; **flush** (the
//!    commit point);
//! 3. the blocks at their home locations; **flush**;
//! 4. journal header with `start = end`; **flush**.
//!
//! A crash before 2 loses the transaction (the journal is empty, so macOS
//! does not look past `end`); a crash after 2 replays it (replay is
//! idempotent). Sequence numbers jump on the first transaction of a mount,
//! so stale block lists after `end` never look like a continuation.

use std::time::{SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{BlockDevice, Error, Result};

use crate::bytes::{be_u32, be_u64, corrupt, dev_read};
use crate::journal::{
    checksum, Endian, BLHDR_CHECKSUM_LEN, JHDR_CHECKSUM_LEN, JIB_IN_FS, MAX_JOURNAL_SIZE, SECTOR,
};
use crate::volume::VolumeHeader;

use super::store::Store;

const BLHDR_CHECK_CHECKSUMS: u32 = 0x1;
const BLHDR_FIRST_HEADER: u32 = 0x2;
/// Largest single journaled block.
const MAX_BLOCK: u64 = 32 << 10;

/// Where the journal is and what its header says.
#[derive(Debug, Clone)]
pub struct JournalInfo {
    pub base: u64,
    pub size: u64,
    pub jhdr_size: u64,
    pub blhdr_size: u64,
    pub endian: Endian,
    pub start: u64,
    pub end: u64,
    pub seq: u32,
    /// Raw header block (`jhdr_size` bytes).
    pub header: Vec<u8>,
}

/// Read and validate the journal info block and journal header.
pub fn read_info(dev: &dyn BlockDevice, vh: &VolumeHeader) -> Result<JournalInfo> {
    let bs = u64::from(vh.block_size);
    let mut jib = [0u8; 52];
    dev_read(dev, u64::from(vh.journal_info_block) * bs, &mut jib)?;
    let flags = be_u32(&jib, 0)?;
    if flags != JIB_IN_FS {
        return Err(Error::Unsupported(format!(
            "journal info block flags 0x{flags:x} (journal on another device or not initialized)"
        )));
    }
    let base = be_u64(&jib, 36)?;
    let jib_size = be_u64(&jib, 44)?;
    let mut first = [0u8; SECTOR as usize];
    dev_read(dev, base, &mut first)?;
    let endian = Endian::detect(&first).ok_or_else(|| corrupt("unknown journal header format"))?;
    let start = endian.u64(&first, 8)?;
    let end = endian.u64(&first, 16)?;
    let size = endian.u64(&first, 24)?;
    let blhdr_size = u64::from(endian.u32(&first, 32)?);
    let stored_ck = endian.u32(&first, 36)?;
    let jhdr_size = u64::from(endian.u32(&first, 40)?);
    let seq = endian.u32(&first, 44)?;
    if checksum(&first[..JHDR_CHECKSUM_LEN], 36) != stored_ck {
        return Err(corrupt("journal header checksum mismatch"));
    }
    if size != jib_size
        || !jhdr_size.is_power_of_two()
        || !(SECTOR..=65536).contains(&jhdr_size)
        || blhdr_size < jhdr_size
        || blhdr_size % jhdr_size != 0
        || blhdr_size > 1 << 20
        || size > MAX_JOURNAL_SIZE
        || size % jhdr_size != 0
        || base % jhdr_size != 0
        || size < jhdr_size + 8 * blhdr_size
        || base.checked_add(size).is_none_or(|e| e > dev.size())
        || !(jhdr_size..size).contains(&start)
        || !(jhdr_size..size).contains(&end)
    {
        return Err(corrupt("journal header values out of range"));
    }
    let mut header = vec![0u8; jhdr_size as usize];
    dev_read(dev, base, &mut header)?;
    Ok(JournalInfo {
        base,
        size,
        jhdr_size,
        blhdr_size,
        endian,
        start,
        end,
        seq,
        header,
    })
}

pub struct JournalWriter {
    info: JournalInfo,
    /// Sequence number of the last transaction written this mount.
    seq: Option<u32>,
}

impl JournalWriter {
    /// A writer for a clean journal (`start == end`).
    pub fn new(info: JournalInfo) -> Result<Self> {
        if info.start != info.end {
            return Err(corrupt("journal is not empty"));
        }
        // Keep the free space at a jhdr_size boundary, as the kernel does.
        if !info.end.is_multiple_of(info.jhdr_size) {
            return Err(Error::Unsupported("journal end not block aligned".into()));
        }
        Ok(Self { info, seq: None })
    }

    /// Largest transaction (block lists plus blocks) one commit may write.
    pub fn max_txn(&self) -> u64 {
        (self.info.size - self.info.jhdr_size) / 2
    }

    fn tbuffer(&self) -> u64 {
        (self.info.blhdr_size / 16) * self.info.jhdr_size
    }

    /// Group `units` (offset-sorted, `jhdr_size` aligned) into journal
    /// blocks and block lists. Returns the lists as `(offset, len)` blocks.
    fn plan(&self, units: &[(u64, Box<[u8]>)]) -> Vec<Vec<(u64, u64)>> {
        let max_entries = (self.info.blhdr_size / 16) as usize - 2;
        let max_block = MAX_BLOCK.min(self.tbuffer() / 2).max(self.info.jhdr_size);
        let max_payload = self
            .tbuffer()
            .saturating_sub(self.info.blhdr_size)
            .max(max_block);
        let mut blocks: Vec<(u64, u64)> = Vec::new();
        for (off, data) in units {
            let len = data.len() as u64;
            match blocks.last_mut() {
                Some((s, l)) if *s + *l == *off && *l + len <= max_block => *l += len,
                _ => blocks.push((*off, len)),
            }
        }
        let mut lists: Vec<Vec<(u64, u64)>> = Vec::new();
        let mut payload = 0u64;
        for b in blocks {
            let fits = lists
                .last()
                .is_some_and(|l| l.len() < max_entries && payload + b.1 <= max_payload);
            if !fits {
                lists.push(Vec::new());
                payload = 0;
            }
            payload += b.1;
            lists.last_mut().expect("pushed").push(b);
        }
        lists
    }

    /// Journal bytes a commit of `units` takes.
    pub fn txn_bytes(&self, units: &[(u64, Box<[u8]>)]) -> u64 {
        self.plan(units)
            .iter()
            .map(|l| self.info.blhdr_size + l.iter().map(|b| b.1).sum::<u64>())
            .sum()
    }

    /// Upper bound of [`JournalWriter::txn_bytes`] for `units` units of
    /// `bytes` bytes in total.
    pub fn estimate(&self, units: u64, bytes: u64) -> u64 {
        let max_entries = self.info.blhdr_size / 16 - 2;
        let max_block = MAX_BLOCK.min(self.tbuffer() / 2).max(self.info.jhdr_size);
        let max_payload = self
            .tbuffer()
            .saturating_sub(self.info.blhdr_size)
            .max(max_block);
        let lists = units.div_ceil(max_entries)
            + bytes.div_ceil(max_payload.saturating_sub(max_block).max(1))
            + 1;
        bytes + lists * self.info.blhdr_size
    }

    fn next_seq(&mut self) -> u32 {
        let next = match self.seq {
            Some(s) => s.wrapping_add(1),
            None => {
                // Jump past anything a stale block list could carry.
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0);
                let jump = (self.info.size / self.info.jhdr_size) as u32;
                self.info
                    .seq
                    .wrapping_add(jump)
                    .wrapping_add(1 + nanos % 16383)
            }
        };
        let next = if next == 0 { 1 } else { next };
        self.seq = Some(next);
        next
    }

    fn wrap(&self, pos: u64) -> u64 {
        if pos >= self.info.size {
            self.info.jhdr_size + (pos - self.info.size)
        } else {
            pos
        }
    }

    /// Write `data` into the circular buffer at journal offset `pos`.
    fn put(&self, store: &Store, mut pos: u64, data: &[u8]) -> Result<u64> {
        let mut done = 0usize;
        while done < data.len() {
            pos = self.wrap(pos);
            let n = (self.info.size - pos).min((data.len() - done) as u64) as usize;
            store
                .device()
                .write_all_at(self.info.base + pos, &data[done..done + n])
                .map_err(Error::Io)?;
            done += n;
            pos += n as u64;
        }
        Ok(self.wrap(pos))
    }

    fn write_header(&mut self, store: &Store, start: u64, end: u64, seq: u32) -> Result<()> {
        let e = self.info.endian;
        let h = &mut self.info.header;
        e.put_u64(h, 8, start);
        e.put_u64(h, 16, end);
        e.put_u32(h, 36, 0);
        e.put_u32(h, 44, seq);
        let ck = checksum(&h[..JHDR_CHECKSUM_LEN], 36);
        e.put_u32(h, 36, ck);
        store
            .device()
            .write_all_at(self.info.base, h)
            .map_err(Error::Io)?;
        self.info.start = start;
        self.info.end = end;
        self.info.seq = seq;
        Ok(())
    }

    /// Commit `units` (offset-sorted `(offset, data)`, `jhdr_size`
    /// aligned) as one transaction, then write them in place.
    pub fn commit(&mut self, store: &Store, units: &[(u64, Box<[u8]>)]) -> Result<()> {
        if units.is_empty() {
            return Ok(());
        }
        if self.txn_bytes(units) > self.max_txn() {
            return Err(Error::NoSpace);
        }
        let lists = self.plan(units);
        let seq = self.next_seq();
        let e = self.info.endian;
        let jbs = self.info.jhdr_size;
        let blhdr_size = self.info.blhdr_size as usize;
        let lookup = |off: u64, len: u64| -> Vec<u8> {
            let mut out = Vec::with_capacity(len as usize);
            let first = units.partition_point(|(o, _)| *o < off);
            for (_, d) in &units[first..] {
                if out.len() as u64 >= len {
                    break;
                }
                out.extend_from_slice(d);
            }
            out.truncate(len as usize);
            out
        };
        let start = self.info.end;
        let mut pos = start;
        for (i, list) in lists.iter().enumerate() {
            let mut hdr = vec![0u8; blhdr_size];
            let payload: u64 = list.iter().map(|b| b.1).sum();
            e.put_u16(&mut hdr, 0, (blhdr_size / 16 - 1) as u16);
            e.put_u16(&mut hdr, 2, (list.len() + 1) as u16);
            e.put_u32(&mut hdr, 4, (self.info.blhdr_size + payload) as u32);
            let flags = if i == 0 {
                BLHDR_CHECK_CHECKSUMS | BLHDR_FIRST_HEADER
            } else {
                BLHDR_CHECK_CHECKSUMS
            };
            e.put_u32(&mut hdr, 12, flags);
            // binfo[0]: bnum 0, bsize 0, sequence number.
            e.put_u32(&mut hdr, 28, seq);
            for (j, &(off, len)) in list.iter().enumerate() {
                let at = 16 * (j + 1);
                e.put_u64(&mut hdr, at, off / jbs);
                e.put_u32(&mut hdr, at + 8, len as u32);
                // Per-block checksum 0: the kernel skips the check.
                e.put_u32(&mut hdr, at + 12, 0);
            }
            let ck = checksum(&hdr[..BLHDR_CHECKSUM_LEN], 8);
            e.put_u32(&mut hdr, 8, ck);
            pos = self.put(store, pos, &hdr)?;
            for &(off, len) in list {
                pos = self.put(store, pos, &lookup(off, len))?;
            }
        }
        store.flush()?;
        self.write_header(store, start, pos, seq)?;
        store.flush()?;
        store.write_in_place(units)?;
        store.flush()?;
        self.write_header(store, pos, pos, seq)?;
        store.flush()
    }
}

/// Replay a dirty journal onto the disk and mark it empty (the volume is
/// then as macOS would leave it after mounting). Only for `HFSJ` volumes;
/// the caller checks that.
pub fn replay_to_disk(store: &Store, vh: &VolumeHeader) -> Result<bool> {
    let info = read_info(store, vh)?;
    if info.start == info.end {
        return Ok(false);
    }
    let dev: std::sync::Arc<dyn BlockDevice> = store.device().clone();
    let mut warnings = Vec::new();
    let Some(overlay) = crate::journal::replay(&dev, vh, &mut warnings) else {
        return Err(Error::ReadOnly(format!(
            "the journal has unfinished transactions that cannot be replayed: {}",
            warnings.join("; ")
        )));
    };
    if let Some(w) = warnings.iter().find(|w| w.contains("stopped")) {
        return Err(Error::ReadOnly(format!("journal replay incomplete: {w}")));
    }
    for (off, data) in overlay.sectors() {
        store.device().write_all_at(off, data).map_err(Error::Io)?;
    }
    store.flush()?;
    let mut w = JournalWriter {
        seq: Some(info.seq),
        info,
    };
    let end = w.info.end;
    let seq = w.info.seq;
    w.write_header(store, end, end, seq)?;
    store.flush()?;
    Ok(true)
}
