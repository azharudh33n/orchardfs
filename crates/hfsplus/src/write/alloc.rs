//! Allocation bitmap (TN1150 "Allocation File"): bit `n` (MSB first) set
//! means allocation block `n` is in use.
//!
//! * Allocation prefers one contiguous run (first right after the fork's
//!   last block, then the first run large enough from the roving
//!   `nextAllocation` hint), else takes runs in bitmap order.
//! * Blocks freed since the last commit are quarantined: they stay free in
//!   the bitmap but are not handed out until the commit that frees them is
//!   durable, so a crash can never leave committed metadata pointing at
//!   blocks that were reused for other data.
//! * The volume's first 1536 and last 1024 bytes are never handed out,
//!   whatever the bitmap says.

use std::collections::BTreeMap;

use orchardfs_vfs::{Error, Result};

use crate::bytes::corrupt;
use crate::volume::Extent;

use super::store::Store;

/// Bitmap bytes read per scan step.
const CHUNK: u64 = 64 << 10;

#[derive(Debug, Clone)]
pub struct Bitmap {
    /// Allocation file extents.
    pub extents: Vec<Extent>,
    pub block_size: u32,
    pub total_blocks: u32,
    /// Freed since the last commit: start -> count.
    pub quarantine: BTreeMap<u32, u32>,
}

impl Bitmap {
    fn phys(&self, byte: u64, len: u64) -> Result<Vec<(u64, u64)>> {
        let bs = u64::from(self.block_size);
        let mut out = Vec::new();
        let (mut off, mut len) = (byte, len);
        let mut ext_start = 0u64;
        for e in &self.extents {
            if len == 0 {
                break;
            }
            let ext_len = u64::from(e.count) * bs;
            if off < ext_start + ext_len {
                let within = off - ext_start;
                let n = (ext_len - within).min(len);
                out.push((u64::from(e.start) * bs + within, n));
                off += n;
                len -= n;
            }
            ext_start += ext_len;
        }
        if len > 0 {
            return Err(corrupt("allocation file shorter than the volume"));
        }
        Ok(out)
    }

    fn read(&self, store: &Store, byte: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        for (p, n) in self.phys(byte, buf.len() as u64)? {
            store.read(p, &mut buf[done..done + n as usize])?;
            done += n as usize;
        }
        Ok(())
    }

    fn write(&self, store: &Store, byte: u64, data: &[u8]) -> Result<()> {
        let mut done = 0usize;
        for (p, n) in self.phys(byte, data.len() as u64)? {
            store.write_meta(p, &data[done..done + n as usize])?;
            done += n as usize;
        }
        Ok(())
    }

    /// Physical byte ranges of the bitmap (for ordering writes).
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        let bs = u64::from(self.block_size);
        self.extents
            .iter()
            .map(|e| (u64::from(e.start) * bs, u64::from(e.count) * bs))
            .collect()
    }

    fn bitmap_bytes(&self) -> u64 {
        u64::from(self.total_blocks).div_ceil(8)
    }

    /// Blocks that must never be allocated.
    fn reserved(&self, block: u32) -> bool {
        let bs = u64::from(self.block_size);
        let b = u64::from(block);
        let total = u64::from(self.total_blocks);
        b * bs < 1536 || (b + 1) * bs + 1024 > total * bs
    }

    /// Set or clear bits for `[start, start + count)`; every bit must be
    /// in the opposite state first.
    fn set_range(&self, store: &Store, start: u32, count: u32, on: bool) -> Result<()> {
        let end = u64::from(start) + u64::from(count);
        if count == 0 || end > u64::from(self.total_blocks) {
            return Err(corrupt(format!(
                "extent {start}+{count} outside the volume"
            )));
        }
        let first_byte = u64::from(start) / 8;
        let last_byte = (end - 1) / 8;
        let mut buf = vec![0u8; (last_byte - first_byte + 1) as usize];
        self.read(store, first_byte, &mut buf)?;
        for b in u64::from(start)..end {
            let i = (b / 8 - first_byte) as usize;
            let mask = 0x80u8 >> (b % 8);
            if (buf[i] & mask != 0) == on {
                return Err(corrupt(format!(
                    "allocation block {b} is already {}",
                    if on { "in use" } else { "free" }
                )));
            }
            buf[i] ^= mask;
        }
        self.write(store, first_byte, &buf)
    }

    /// Cut `[s, e)` around quarantined and reserved blocks.
    fn usable(&self, s: u32, e: u32, out: &mut Vec<(u32, u32)>) {
        let mut cur = s;
        while cur < e && self.reserved(cur) {
            cur += 1;
        }
        let mut end = e;
        while end > cur && self.reserved(end - 1) {
            end -= 1;
        }
        // Quarantine entries that may overlap [cur, end).
        let lo = self
            .quarantine
            .range(..cur)
            .next_back()
            .map_or(cur, |(&qs, _)| qs);
        for (&qs, &qc) in self.quarantine.range(lo..end) {
            let qe = qs + qc;
            if qe <= cur {
                continue;
            }
            if qs > cur {
                out.push((cur, qs.min(end)));
            }
            cur = cur.max(qe);
            if cur >= end {
                return;
            }
        }
        if cur < end {
            out.push((cur, end));
        }
    }

    /// Free runs `[s, e)` (usable ones only) in `[from, to)`, in order;
    /// `f` returns false to stop.
    fn scan(
        &self,
        store: &Store,
        from: u32,
        to: u32,
        f: &mut dyn FnMut(u32, u32) -> bool,
    ) -> Result<()> {
        let mut run_start: Option<u32> = None;
        let mut pos = u64::from(from) / 8 * 8;
        let to = u64::from(to.min(self.total_blocks));
        let mut buf = vec![0u8; CHUNK as usize];
        let mut parts = Vec::new();
        let mut emit = |s: u32, e: u32, f: &mut dyn FnMut(u32, u32) -> bool| -> bool {
            parts.clear();
            self.usable(s, e, &mut parts);
            parts.iter().all(|&(a, b)| f(a, b))
        };
        while pos < to {
            let byte = pos / 8;
            let n = CHUNK.min(self.bitmap_bytes() - byte) as usize;
            self.read(store, byte, &mut buf[..n])?;
            for (i, &v) in buf[..n].iter().enumerate() {
                let base = (byte + i as u64) * 8;
                if base >= to {
                    break;
                }
                if v == 0xFF && run_start.is_none() {
                    continue;
                }
                if v == 0 && run_start.is_some() && base + 8 <= to {
                    continue;
                }
                for bit in 0..8u64 {
                    let b = base + bit;
                    if b >= to {
                        break;
                    }
                    let free = v & (0x80 >> bit) == 0 && b >= u64::from(from);
                    match (free, run_start) {
                        (true, None) => run_start = Some(b as u32),
                        (false, Some(s)) => {
                            run_start = None;
                            if !emit(s, b as u32, f) {
                                return Ok(());
                            }
                        }
                        _ => {}
                    }
                }
            }
            pos = (byte + n as u64) * 8;
        }
        if let Some(s) = run_start {
            emit(s, to as u32, f);
        }
        Ok(())
    }

    /// Free blocks in the bitmap (zero bits below `total_blocks`).
    pub fn count_free(&self, store: &Store) -> Result<u64> {
        let mut free = 0u64;
        let mut pos = 0u64;
        let mut buf = vec![0u8; CHUNK as usize];
        let bytes = self.bitmap_bytes();
        while pos < bytes {
            let n = CHUNK.min(bytes - pos) as usize;
            self.read(store, pos, &mut buf[..n])?;
            for (i, &v) in buf[..n].iter().enumerate() {
                let base = (pos + i as u64) * 8;
                let valid = (u64::from(self.total_blocks) - base).min(8) as u32;
                let mask = !(0xFFu8.checked_shr(valid).unwrap_or(0));
                free += u64::from((!v & mask).count_ones());
            }
            pos += n as u64;
        }
        Ok(free)
    }

    /// The whole bitmap (one bit per block).
    pub fn read_all(&self, store: &Store) -> Result<Vec<u8>> {
        let mut b = vec![0u8; self.bitmap_bytes() as usize];
        self.read(store, 0, &mut b)?;
        Ok(b)
    }

    pub fn is_allocated(&self, store: &Store, block: u32) -> Result<bool> {
        let mut b = [0u8];
        self.read(store, u64::from(block) / 8, &mut b)?;
        Ok(b[0] & (0x80 >> (block % 8)) != 0)
    }

    /// Allocate `want` blocks; `near` is the block right after the fork's
    /// end (tried first), `hint` the roving start. With `granule > 1`
    /// every extent is a multiple of `granule` blocks. Marks the bits;
    /// the caller updates `freeBlocks`.
    pub fn allocate(
        &self,
        store: &Store,
        want: u32,
        near: Option<u32>,
        hint: u32,
        granule: u32,
    ) -> Result<Vec<Extent>> {
        let g = granule.max(1);
        if want == 0 {
            return Ok(Vec::new());
        }
        if !want.is_multiple_of(g) {
            return Err(corrupt("allocation not a multiple of its granule"));
        }
        let mut got: Vec<Extent> = Vec::new();
        let mut remaining = want;
        // 1. Right after the fork.
        if let Some(n) = near.filter(|&n| n < self.total_blocks) {
            let mut run = None;
            self.scan(store, n, n.saturating_add(remaining), &mut |s, e| {
                if s == n {
                    run = Some(e - s);
                }
                false
            })?;
            if let Some(len) = run {
                let len = len / g * g;
                if len > 0 {
                    // Mark now so the search below cannot find it again (on
                    // failure the whole operation is rolled back).
                    self.set_range(store, n, len, true)?;
                    got.push(Extent {
                        start: n,
                        count: len,
                    });
                    remaining -= len;
                }
            }
        }
        let near_taken = !got.is_empty();
        // 2. One run large enough, from the hint (wrapping); else 3. the
        // runs met on the way.
        if remaining > 0 {
            let hint = if hint >= self.total_blocks { 0 } else { hint };
            let mut whole: Option<Extent> = None;
            let mut pieces: Vec<Extent> = Vec::new();
            let mut pieces_sum = 0u32;
            for (from, to) in [(hint, self.total_blocks), (0, hint)] {
                if whole.is_some() || from >= to {
                    continue;
                }
                self.scan(store, from, to, &mut |s, e| {
                    let len = (e - s) / g * g;
                    if len >= remaining {
                        whole = Some(Extent {
                            start: s,
                            count: remaining,
                        });
                        return false;
                    }
                    if len > 0 && pieces_sum < remaining {
                        pieces.push(Extent {
                            start: s,
                            count: len,
                        });
                        pieces_sum += len;
                    }
                    true
                })?;
            }
            match whole {
                Some(e) => got.push(e),
                None if pieces_sum >= remaining => {
                    for mut p in pieces {
                        if remaining == 0 {
                            break;
                        }
                        p.count = p.count.min(remaining);
                        remaining -= p.count;
                        got.push(p);
                    }
                }
                None => return Err(Error::NoSpace),
            }
        }
        for e in got.iter().skip(usize::from(near_taken)) {
            self.set_range(store, e.start, e.count, true)?;
        }
        Ok(got)
    }

    /// Clear the bits of `e` and quarantine the blocks until the next
    /// commit.
    pub fn free(&mut self, store: &Store, e: Extent) -> Result<()> {
        self.set_range(store, e.start, e.count, false)?;
        self.quarantine.insert(e.start, e.count);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write::btree::tests::MemDev;
    use std::sync::{Arc, Mutex};

    /// 1000 blocks of 512 bytes; bitmap in block 3 (one block = 4096 bits).
    fn setup() -> (Store, Bitmap) {
        let dev = Arc::new(MemDev(Mutex::new(vec![0u8; 1000 * 512])));
        let store = Store::new(dev, 512);
        let bm = Bitmap {
            extents: vec![Extent { start: 3, count: 1 }],
            block_size: 512,
            total_blocks: 1000,
            quarantine: BTreeMap::new(),
        };
        // Reserved first 3 blocks, bitmap block, and last 2 blocks in use.
        bm.set_range(&store, 0, 4, true).unwrap();
        bm.set_range(&store, 998, 2, true).unwrap();
        (store, bm)
    }

    #[test]
    fn allocates_contiguous_after_the_fork_then_from_the_hint() {
        let (store, mut bm) = setup();
        assert_eq!(bm.count_free(&store).unwrap(), 994);
        let a = bm.allocate(&store, 10, None, 0, 1).unwrap();
        assert_eq!(
            a,
            vec![Extent {
                start: 4,
                count: 10
            }]
        );
        // Extend in place right after the first allocation.
        let b = bm.allocate(&store, 5, Some(14), 100, 1).unwrap();
        assert_eq!(
            b,
            vec![Extent {
                start: 14,
                count: 5
            }]
        );
        // Taken block at 19: `near` cannot be used, the hint is.
        bm.allocate(&store, 1, Some(19), 0, 1).unwrap();
        let c = bm.allocate(&store, 3, Some(19), 500, 1).unwrap();
        assert_eq!(
            c,
            vec![Extent {
                start: 500,
                count: 3
            }]
        );
        assert_eq!(bm.count_free(&store).unwrap(), 994 - 19);
        // Freed blocks are not reused before the commit.
        bm.free(
            &store,
            Extent {
                start: 4,
                count: 10,
            },
        )
        .unwrap();
        let d = bm.allocate(&store, 4, None, 0, 1).unwrap();
        assert_eq!(
            d,
            vec![Extent {
                start: 20,
                count: 4
            }]
        );
        bm.quarantine.clear();
        let e = bm.allocate(&store, 4, None, 0, 1).unwrap();
        assert_eq!(e, vec![Extent { start: 4, count: 4 }]);
        // Double free is corruption.
        assert!(bm
            .free(
                &store,
                Extent {
                    start: 900,
                    count: 1
                }
            )
            .is_err());
    }

    #[test]
    fn fragments_granules_and_no_space() {
        let (store, bm) = setup();
        // Leave free holes of 3 blocks every 10 blocks.
        let mut b = 4;
        while b + 10 <= 998 {
            bm.set_range(&store, b, 7, true).unwrap();
            b += 10;
        }
        bm.set_range(&store, b, 998 - b, true).unwrap();
        let free = bm.count_free(&store).unwrap() as u32;
        let got = bm.allocate(&store, 7, None, 0, 1).unwrap();
        assert_eq!(got.iter().map(|e| e.count).sum::<u32>(), 7);
        assert_eq!(got.len(), 3);
        // Granule 2: every extent even.
        let got = bm.allocate(&store, 6, None, 0, 2).unwrap();
        assert!(got.iter().all(|e| e.count % 2 == 0), "{got:?}");
        assert!(matches!(
            bm.allocate(&store, free, None, 0, 1),
            Err(Error::NoSpace)
        ));
    }
}
