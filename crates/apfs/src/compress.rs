//! Transparent decmpfs compression, decoded by `orchardfs-decmpfs`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use orchardfs_decmpfs::{ChunkCache, Decmpfs, ReadAt};
use orchardfs_vfs::{Error, Result};

use crate::bytes::corrupt;
use crate::records::{Inode, XattrData};
use crate::volume::{ApfsVolume, DECMPFS_EA_NAME, RESOURCE_FORK_EA_NAME};

/// Parsed files kept per volume before the cache is cleared.
const FILE_CACHE_LIMIT: usize = 64;

/// The part of the decmpfs header the volume needs for metadata.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Header {
    pub size: u64,
}

impl Header {
    pub fn parse(xattr: &[u8]) -> Result<Self> {
        Ok(Self {
            size: orchardfs_decmpfs::parse_header(xattr)?.uncompressed_size,
        })
    }
}

struct OpenFile {
    dec: Decmpfs,
    fork: Option<XattrData>,
}

#[derive(Default)]
pub(crate) struct Cache {
    files: Mutex<HashMap<u64, Arc<OpenFile>>>,
    /// Decoded chunks keyed by `(inode, chunk index)`, inline payloads
    /// included, bounded by total size.
    chunks: ChunkCache,
}

#[cfg(test)]
impl Cache {
    pub fn chunks(&self) -> &ChunkCache {
        &self.chunks
    }
}

/// The resource fork of a compressed file as a random-access source.
struct Fork<'a> {
    vol: &'a ApfsVolume,
    data: &'a XattrData,
}

impl ReadAt for Fork<'_> {
    fn len(&self) -> u64 {
        match self.data {
            XattrData::Embedded(d) => d.len() as u64,
            XattrData::Stream { size, .. } => *size,
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        match self.data {
            XattrData::Embedded(d) => d.as_slice().read_at(offset, buf),
            XattrData::Stream { oid, size } => {
                let n = self.vol.read_stream(*oid, *size, offset, buf)?;
                if n != buf.len() {
                    return Err(corrupt("read past end of resource fork"));
                }
                Ok(())
            }
        }
    }
}

fn open_file(vol: &ApfsVolume, ino: &Inode) -> Result<Arc<OpenFile>> {
    let cache = &vol.decmpfs_cache;
    if let Some(f) = cache
        .files
        .lock()
        .ok()
        .and_then(|m| m.get(&ino.id).cloned())
    {
        return Ok(f);
    }
    let attr = vol
        .find_xattr(ino.id, DECMPFS_EA_NAME)?
        .ok_or_else(|| corrupt("compressed file without decmpfs xattr"))?;
    let attr = vol.xattr_value(&attr)?;
    let fork = vol
        .find_xattr(ino.id, RESOURCE_FORK_EA_NAME)?
        .map(|x| x.data);
    let dec = {
        let reader = fork.as_ref().map(|data| Fork { vol, data });
        Decmpfs::new(&attr, reader.as_ref().map(|r| r as &dyn ReadAt))?
    };
    let f = Arc::new(OpenFile { dec, fork });
    if let Ok(mut m) = cache.files.lock() {
        if m.len() >= FILE_CACHE_LIMIT {
            m.clear();
        }
        m.insert(ino.id, f.clone());
    }
    Ok(f)
}

fn chunk(vol: &ApfsVolume, id: u64, f: &OpenFile, index: u64) -> Result<Arc<Vec<u8>>> {
    vol.decmpfs_cache.chunks.get_or_decode((id, index), || {
        let reader = f.fork.as_ref().map(|data| Fork { vol, data });
        f.dec
            .decode_chunk(index, reader.as_ref().map(|r| r as &dyn ReadAt))
    })
}

/// Read decompressed bytes of a compressed file.
pub(crate) fn read(
    vol: &ApfsVolume,
    ino: &Inode,
    header: &Header,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize> {
    if offset >= header.size || buf.is_empty() {
        return Ok(0);
    }
    let f = open_file(vol, ino)?;
    let size = f.dec.uncompressed_size();
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset.saturating_add(done as u64);
        if pos >= size {
            break;
        }
        let index = f.dec.chunk_index(pos);
        let (start, _) = f.dec.chunk_range(index);
        let data = chunk(vol, ino.id, &f, index)?;
        let avail = usize::try_from(pos - start)
            .ok()
            .and_then(|w| data.get(w..))
            .unwrap_or_default();
        let n = avail.len().min(buf.len() - done);
        if n == 0 {
            return Err(Error::Corrupt(
                "decompressed chunk shorter than expected".into(),
            ));
        }
        buf[done..done + n].copy_from_slice(&avail[..n]);
        done += n;
    }
    Ok(done)
}
