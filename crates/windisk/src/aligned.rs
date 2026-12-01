//! Unaligned reads on top of a device that only accepts sector-aligned I/O.
//!
//! Raw disk handles need the offset, the length and the buffer address to be
//! multiples of the sector size. [`read_at`] reads the whole aligned span
//! into an aligned scratch buffer and copies the requested bytes out, so
//! callers can read any range.

use std::io;

/// Largest single device read, in bytes. A multiple of every sector size.
pub(crate) const MAX_CHUNK: usize = 1 << 20;

/// A device that reads whole, aligned sectors.
pub(crate) trait AlignedRead {
    /// Fill `buf` from `offset`. `offset`, `buf.len()` and the address of
    /// `buf` are multiples of the sector size.
    fn read_aligned(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

/// A heap buffer whose usable part starts at an `align`-byte boundary.
struct AlignedBuf {
    storage: Vec<u8>,
    start: usize,
    len: usize,
}

impl AlignedBuf {
    fn new(len: usize, align: usize) -> Self {
        let storage = vec![0u8; len + align];
        let start = storage.as_ptr().align_offset(align);
        assert!(start < align, "cannot align buffer");
        Self {
            storage,
            start,
            len,
        }
    }

    fn slice(&mut self, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.len);
        &mut self.storage[self.start..self.start + len]
    }
}

/// Read `buf.len()` bytes at `offset` from a device of `size` bytes whose
/// sector size is `sector` (a power of two). Device reads are at most
/// `chunk` bytes (a multiple of `sector`).
pub(crate) fn read_at(
    dev: &impl AlignedRead,
    sector: usize,
    chunk: usize,
    size: u64,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    debug_assert!(sector.is_power_of_two() && chunk.is_multiple_of(sector) && chunk > 0);
    let end = offset
        .checked_add(buf.len() as u64)
        .filter(|&end| end <= size)
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    if buf.is_empty() {
        return Ok(());
    }
    let s = sector as u64;
    let span_total = round_up(end, s) - offset / s * s;
    let mut scratch = AlignedBuf::new(span_total.min(chunk as u64) as usize, sector);
    let mut pos = offset;
    let mut done = 0usize;
    while pos < end {
        let start = pos / s * s;
        let span = (round_up(end, s) - start).min(chunk as u64) as usize;
        let data = scratch.slice(span);
        dev.read_aligned(start, data)?;
        let skip = (pos - start) as usize;
        let n = (span - skip).min(buf.len() - done);
        buf[done..done + n].copy_from_slice(&data[skip..skip + n]);
        done += n;
        pos += n as u64;
    }
    Ok(())
}

/// A device that also writes whole, aligned sectors.
pub(crate) trait AlignedWrite: AlignedRead {
    /// Write `buf` at `offset`. `offset`, `buf.len()` and the address of
    /// `buf` are multiples of the sector size.
    fn write_aligned(&self, offset: u64, buf: &[u8]) -> io::Result<()>;
}

/// Write `buf` at `offset` on a device of `size` bytes whose sector size is
/// `sector` (a power of two). A sector that `buf` covers only partly is
/// read first and written back with the new bytes in place
/// (read-modify-write). Device writes are at most `chunk` bytes (a
/// multiple of `sector`) and go out in ascending order.
///
/// Not atomic: the caller serializes writes, so two writes into the same
/// sector cannot lose each other's bytes.
pub(crate) fn write_at(
    dev: &impl AlignedWrite,
    sector: usize,
    chunk: usize,
    size: u64,
    offset: u64,
    buf: &[u8],
) -> io::Result<()> {
    debug_assert!(sector.is_power_of_two() && chunk.is_multiple_of(sector) && chunk > 0);
    let end = offset
        .checked_add(buf.len() as u64)
        .filter(|&end| end <= size)
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    if buf.is_empty() {
        return Ok(());
    }
    let s = sector as u64;
    let span_total = round_up(end, s) - offset / s * s;
    let mut scratch = AlignedBuf::new(span_total.min(chunk as u64) as usize, sector);
    let mut pos = offset;
    let mut done = 0usize;
    while pos < end {
        let start = pos / s * s;
        let span = (round_up(end, s) - start).min(chunk as u64) as usize;
        let skip = (pos - start) as usize;
        let n = (span - skip).min(buf.len() - done);
        let data = scratch.slice(span);
        // Partial first or last sector: keep the bytes around the new ones.
        if skip != 0 {
            dev.read_aligned(start, &mut data[..sector])?;
        }
        if skip + n < span && (skip == 0 || span > sector) {
            dev.read_aligned(start + (span - sector) as u64, &mut data[span - sector..])?;
        }
        data[skip..skip + n].copy_from_slice(&buf[done..done + n]);
        dev.write_aligned(start, data)?;
        done += n;
        pos += n as u64;
    }
    Ok(())
}

fn round_up(v: u64, to: u64) -> u64 {
    v.div_ceil(to) * to
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// In-memory device that rejects any unaligned request.
    struct Strict {
        data: Vec<u8>,
        sector: usize,
        calls: Cell<usize>,
    }

    impl AlignedRead for Strict {
        fn read_aligned(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            assert_eq!(offset % self.sector as u64, 0, "unaligned offset {offset}");
            assert_eq!(buf.len() % self.sector, 0, "unaligned length {}", buf.len());
            assert_eq!(buf.as_ptr() as usize % self.sector, 0, "unaligned buffer");
            let o = offset as usize;
            let src = self
                .data
                .get(o..o + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    fn device(sector: usize, sectors: usize) -> Strict {
        let data = (0..sector * sectors)
            .map(|i| (i * 7 + i / 251) as u8)
            .collect();
        Strict {
            data,
            sector,
            calls: Cell::new(0),
        }
    }

    #[test]
    fn any_range_reads_correct_bytes() {
        for sector in [512usize, 4096] {
            let dev = device(sector, 40);
            let size = dev.data.len() as u64;
            let chunk = sector * 3;
            let offsets = [0, 1, sector - 1, sector, sector + 7, 5 * sector - 3];
            let lens = [
                0,
                1,
                2,
                sector - 1,
                sector,
                sector + 1,
                3 * sector,
                7 * sector + 5,
            ];
            for &off in &offsets {
                for &len in &lens {
                    let mut buf = vec![0u8; len];
                    read_at(&dev, sector, chunk, size, off as u64, &mut buf).unwrap();
                    assert_eq!(
                        buf,
                        dev.data[off..off + len],
                        "sector {sector} off {off} len {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn large_reads_are_chunked() {
        let dev = device(512, 64);
        let mut buf = vec![0u8; 512 * 10 + 3];
        read_at(&dev, 512, 1024, dev.data.len() as u64, 100, &mut buf).unwrap();
        assert_eq!(buf, dev.data[100..100 + buf.len()]);
        // 11 sectors touched, two per call.
        assert_eq!(dev.calls.get(), 6);
    }

    #[test]
    fn reads_up_to_the_last_byte() {
        let dev = device(512, 4);
        let size = dev.data.len() as u64;
        let mut buf = [0u8; 10];
        read_at(&dev, 512, MAX_CHUNK, size, size - 10, &mut buf).unwrap();
        assert_eq!(buf, dev.data[dev.data.len() - 10..]);
    }

    /// Writable in-memory device that rejects any unaligned request and
    /// records the order of its writes.
    struct StrictRw {
        data: std::cell::RefCell<Vec<u8>>,
        sector: usize,
        writes: std::cell::RefCell<Vec<(u64, usize)>>,
    }

    impl StrictRw {
        fn new(sector: usize, sectors: usize) -> Self {
            Self {
                data: std::cell::RefCell::new(
                    (0..sector * sectors).map(|i| (i * 13 + 5) as u8).collect(),
                ),
                sector,
                writes: Default::default(),
            }
        }

        fn check(&self, offset: u64, len: usize, ptr: *const u8) {
            assert_eq!(offset % self.sector as u64, 0, "unaligned offset {offset}");
            assert_eq!(len % self.sector, 0, "unaligned length {len}");
            assert_eq!(ptr as usize % self.sector, 0, "unaligned buffer");
        }
    }

    impl AlignedRead for StrictRw {
        fn read_aligned(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            self.check(offset, buf.len(), buf.as_ptr());
            let o = offset as usize;
            buf.copy_from_slice(&self.data.borrow()[o..o + buf.len()]);
            Ok(())
        }
    }

    impl AlignedWrite for StrictRw {
        fn write_aligned(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
            self.check(offset, buf.len(), buf.as_ptr());
            let o = offset as usize;
            self.data.borrow_mut()[o..o + buf.len()].copy_from_slice(buf);
            self.writes.borrow_mut().push((offset, buf.len()));
            Ok(())
        }
    }

    #[test]
    fn any_range_writes_exactly_those_bytes() {
        for sector in [512usize, 4096] {
            let offsets = [0, 1, sector - 1, sector, sector + 7, 5 * sector - 3];
            let lens = [
                0,
                1,
                2,
                sector - 1,
                sector,
                sector + 1,
                3 * sector,
                7 * sector + 5,
            ];
            for &off in &offsets {
                for &len in &lens {
                    let dev = StrictRw::new(sector, 40);
                    let size = dev.data.borrow().len() as u64;
                    let mut want = dev.data.borrow().clone();
                    let new: Vec<u8> = (0..len).map(|i| (i % 251) as u8 ^ 0xA5).collect();
                    want[off..off + len].copy_from_slice(&new);
                    write_at(&dev, sector, sector * 3, size, off as u64, &new).unwrap();
                    assert_eq!(
                        *dev.data.borrow(),
                        want,
                        "sector {sector} off {off} len {len}"
                    );
                    // Ascending, non-overlapping device writes.
                    let w = dev.writes.borrow();
                    assert!(w.windows(2).all(|p| p[0].0 + p[0].1 as u64 <= p[1].0));
                }
            }
        }
    }

    #[test]
    fn aligned_writes_need_no_reads() {
        let dev = StrictRw::new(512, 16);
        let size = dev.data.borrow().len() as u64;
        // Count reads by poisoning: an aligned write must not read at all.
        struct NoRead<'a>(&'a StrictRw);
        impl AlignedRead for NoRead<'_> {
            fn read_aligned(&self, _: u64, _: &mut [u8]) -> io::Result<()> {
                panic!("aligned write read the device");
            }
        }
        impl AlignedWrite for NoRead<'_> {
            fn write_aligned(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
                self.0.write_aligned(offset, buf)
            }
        }
        write_at(&NoRead(&dev), 512, 1024, size, 1024, &[7u8; 2048]).unwrap();
        assert_eq!(*dev.writes.borrow(), [(1024, 1024), (2048, 1024)]);
        assert!(dev.data.borrow()[1024..3072].iter().all(|&b| b == 7));
    }

    #[test]
    fn write_past_end_is_eof_and_writes_nothing() {
        let dev = StrictRw::new(512, 4);
        let size = dev.data.borrow().len() as u64;
        let before = dev.data.borrow().clone();
        let err = write_at(&dev, 512, MAX_CHUNK, size, size - 1, &[1, 2]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let err = write_at(&dev, 512, MAX_CHUNK, size, u64::MAX, &[1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(*dev.data.borrow(), before);
        assert!(dev.writes.borrow().is_empty());
        // The very last byte is writable.
        write_at(&dev, 512, MAX_CHUNK, size, size - 1, &[9]).unwrap();
        assert_eq!(dev.data.borrow()[size as usize - 1], 9);
    }

    #[test]
    fn past_end_is_eof() {
        let dev = device(512, 4);
        let size = dev.data.len() as u64;
        let mut buf = [0u8; 2];
        let err = read_at(&dev, 512, MAX_CHUNK, size, size - 1, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let err = read_at(&dev, 512, MAX_CHUNK, size, u64::MAX, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(dev.calls.get(), 0);
    }
}
