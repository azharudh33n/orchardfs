//! Reading a fork (data, resource, special file or attribute fork) through
//! its extent list.

use orchardfs_vfs::{BlockDevice, Result};

use crate::bytes::{corrupt, dev_read};
use crate::volume::{Extent, ForkData};

pub const DATA_FORK: u8 = 0x00;
pub const RESOURCE_FORK: u8 = 0xFF;

/// A fork with its complete extent list (inline plus overflow extents).
#[derive(Debug, Clone, Default)]
pub struct Fork {
    pub logical_size: u64,
    block_size: u32,
    extents: Vec<Extent>,
}

impl Fork {
    /// Build a fork from its fork data and a lookup for overflow extents.
    /// `overflow(start_block)` returns the extent record that starts at
    /// fork block `start_block`, if any.
    pub fn build(
        fd: &ForkData,
        block_size: u32,
        mut overflow: impl FnMut(u32) -> Result<Option<[Extent; 8]>>,
    ) -> Result<Self> {
        let mut extents: Vec<Extent> = Vec::new();
        let mut blocks: u64 = 0;
        let add = |list: &[Extent], extents: &mut Vec<Extent>, blocks: &mut u64| {
            let mut added = 0;
            for e in list.iter().take_while(|e| e.count > 0) {
                extents.push(*e);
                *blocks += u64::from(e.count);
                added += 1;
            }
            added
        };
        add(&fd.extents, &mut extents, &mut blocks);
        let needed = fd.logical_size.div_ceil(u64::from(block_size));
        // Only look for overflow extents when the inline ones fall short.
        while blocks < needed && extents.len() >= 8 {
            let Ok(start) = u32::try_from(blocks) else {
                return Err(corrupt("fork larger than 2^32 blocks"));
            };
            let Some(more) = overflow(start)? else {
                break;
            };
            if add(&more, &mut extents, &mut blocks) == 0 {
                break;
            }
        }
        Ok(Self {
            logical_size: fd.logical_size,
            block_size,
            extents,
        })
    }

    /// Fork made only of the extents in `fd` (special files that cannot have
    /// overflow extents).
    pub fn inline(fd: &ForkData, block_size: u32) -> Self {
        Self::build(fd, block_size, |_| Ok(None)).unwrap_or_default()
    }

    /// The complete extent list (inline plus overflow), in fork order.
    pub fn extents(&self) -> &[Extent] {
        &self.extents
    }

    /// Read up to `buf.len()` bytes at `offset`; returns 0 at end of fork.
    pub fn read_at(&self, dev: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.logical_size {
            return Ok(0);
        }
        let want = (self.logical_size - offset).min(buf.len() as u64) as usize;
        let bs = u64::from(self.block_size);
        let mut done = 0usize;
        let mut ext_start = 0u64; // fork byte offset of the current extent
        for e in &self.extents {
            if done == want {
                break;
            }
            let ext_len = u64::from(e.count) * bs;
            let ext_end = ext_start.saturating_add(ext_len);
            let pos = offset + done as u64;
            if pos < ext_end {
                let within = pos - ext_start;
                let n = (ext_end - pos).min((want - done) as u64) as usize;
                let phys = u64::from(e.start) * bs + within;
                dev_read(dev, phys, &mut buf[done..done + n])?;
                done += n;
            }
            ext_start = ext_end;
        }
        if done < want {
            return Err(corrupt(format!(
                "fork extents cover {ext_start} bytes but logical size is {}",
                self.logical_size
            )));
        }
        Ok(done)
    }

    /// Read exactly `buf.len()` bytes at `offset`.
    pub fn read_exact_at(&self, dev: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<()> {
        if self.read_at(dev, offset, buf)? != buf.len() {
            return Err(corrupt("read past end of fork"));
        }
        Ok(())
    }

    /// Whole fork in memory, refusing anything larger than `limit`.
    pub fn read_all(&self, dev: &dyn BlockDevice, limit: u64) -> Result<Vec<u8>> {
        if self.logical_size > limit {
            return Err(corrupt(format!(
                "fork of {} bytes is larger than the {limit} byte limit",
                self.logical_size
            )));
        }
        let mut buf = vec![0u8; self.logical_size as usize];
        self.read_exact_at(dev, 0, &mut buf)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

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

    fn fd(size: u64, ext: &[(u32, u32)]) -> ForkData {
        let mut f = ForkData {
            logical_size: size,
            ..Default::default()
        };
        for (i, &(start, count)) in ext.iter().enumerate() {
            f.extents[i] = Extent { start, count };
        }
        f
    }

    #[test]
    fn maps_offsets_across_extents_and_overflow() {
        // 512-byte blocks; block n is filled with byte n.
        let dev = Mem((0..64u8).flat_map(|b| [b; 512]).collect());
        let mut inline = fd(10 * 512 - 100, &[]);
        for (i, e) in inline.extents.iter_mut().enumerate() {
            *e = Extent {
                start: 40 + i as u32,
                count: 1,
            };
        }
        let fork = Fork::build(&inline, 512, |start| {
            assert_eq!(start, 8);
            let mut e = [Extent::default(); 8];
            e[0] = Extent { start: 2, count: 2 };
            Ok(Some(e))
        })
        .unwrap();
        let mut buf = vec![0u8; 1024];
        assert_eq!(fork.read_at(&dev, 511, &mut buf).unwrap(), 1024);
        assert_eq!(buf[0], 40);
        assert_eq!(buf[1], 41);
        assert_eq!(buf[513], 42);
        // Crosses from the last inline extent into the overflow extent.
        assert_eq!(fork.read_at(&dev, 8 * 512 - 1, &mut buf[..2]).unwrap(), 2);
        assert_eq!(&buf[..2], &[47, 2]);
        // Short read at end of fork, then EOF.
        assert_eq!(fork.read_at(&dev, 10 * 512 - 150, &mut buf).unwrap(), 50);
        assert_eq!(buf[0], 3);
        assert_eq!(fork.read_at(&dev, 10 * 512 - 100, &mut buf).unwrap(), 0);
    }

    #[test]
    fn missing_extents_and_bad_blocks_are_corrupt() {
        let dev = Mem(vec![0; 4096]);
        let fork = Fork::inline(&fd(2048, &[(0, 1)]), 512);
        let mut buf = [0u8; 1024];
        assert!(fork.read_at(&dev, 0, &mut buf).is_err());
        let fork = Fork::inline(&fd(512, &[(u32::MAX, 1)]), 512);
        assert!(fork.read_at(&dev, 0, &mut buf).is_err());
        assert!(fork.read_all(&dev, 100).is_err());
    }
}
