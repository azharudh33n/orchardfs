//! Decoder for decmpfs, Apple's transparent file compression, shared by the
//! HFS+ and APFS readers.
//!
//! A compressed file has the `UF_COMPRESSED` BSD flag and a `com.apple.decmpfs`
//! extended attribute. The attribute starts with a 16-byte little-endian
//! header:
//!
//! | offset | size | field                                   |
//! |-------:|-----:|-----------------------------------------|
//! | 0      | 4    | magic `fpmc` (`0x636D7066` as LE u32)   |
//! | 4      | 4    | compression type                        |
//! | 8      | 8    | uncompressed size                       |
//!
//! Odd compression types (3 zlib, 7 LZVN, 11 LZFSE) keep the compressed
//! payload in the attribute itself, after the header. Even types (4, 8, 12)
//! keep it in the resource fork, split in independent 64 KiB chunks:
//!
//! * type 4 (zlib): a classic resource fork. Its header (big-endian) gives the
//!   data offset; at that offset is a big-endian resource length, then a
//!   little-endian chunk count and `(offset, size)` little-endian pairs. Chunk
//!   offsets are relative to the position of the chunk count.
//! * types 8 and 12 (LZVN, LZFSE): the fork starts with `n + 1` little-endian
//!   u32 offsets; chunk `i` is the byte range `[off[i], off[i + 1])`.
//!
//! A chunk (or inline payload) whose first byte is a "stored" marker holds the
//! data uncompressed after that byte: low nibble `0xF` (usually `0xFF`) for
//! zlib, `0x06` for LZVN, and `0x06` or `0xFF` for LZFSE (neither can start a
//! valid stream of that codec).
//!
//! Every on-disk value is untrusted: sizes and offsets are bounds-checked,
//! decoders never produce more than the expected chunk size, and a panic in
//! a codec is turned into [`Error::Corrupt`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};

use orchardfs_vfs::{Error, Result};

/// `fpmc` read as a little-endian u32.
pub const MAGIC: u32 = 0x636D_7066;
/// Length of the fixed header at the start of the `com.apple.decmpfs` xattr.
pub const HEADER_LEN: usize = 16;
/// Uncompressed size of every chunk except the last one.
pub const CHUNK_SIZE: u64 = 0x1_0000;
/// Name of the extended attribute holding the decmpfs header.
pub const XATTR_NAME: &str = "com.apple.decmpfs";
/// `UF_COMPRESSED` BSD file flag.
pub const UF_COMPRESSED: u32 = 0x20;

/// Largest uncompressed size accepted for an inline (xattr) payload.
const MAX_INLINE_SIZE: u64 = 64 << 20;
/// Largest compressed chunk accepted from a resource fork.
const MAX_CHUNK_INPUT: u64 = 1 << 20;

/// Compression algorithm of a decmpfs file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Zlib,
    Lzvn,
    Lzfse,
}

/// Parsed decmpfs header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub compression_type: u32,
    pub uncompressed_size: u64,
}

/// Random-access source for the resource fork of a compressed file.
pub trait ReadAt {
    /// Logical length in bytes.
    fn len(&self) -> u64;

    /// True when the source holds no bytes.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fill `buf` from `offset`. Reading past [`ReadAt::len`] is an error.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

impl ReadAt for &[u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let src = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..start.checked_add(buf.len())?))
            .ok_or_else(|| corrupt("read past end of resource fork"))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

impl ReadAt for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.as_slice().read_at(offset, buf)
    }
}

/// Parse the 16-byte header of a `com.apple.decmpfs` attribute.
pub fn parse_header(xattr: &[u8]) -> Result<Header> {
    let magic = le_u32(xattr, 0)?;
    if magic != MAGIC {
        return Err(corrupt(format!("bad magic 0x{magic:08x}")));
    }
    Ok(Header {
        compression_type: le_u32(xattr, 4)?,
        uncompressed_size: le_u64(xattr, 8)?,
    })
}

/// Codec and storage location for a compression type, or `None` when the
/// type is not supported.
pub fn codec_for(compression_type: u32) -> Option<(Codec, bool)> {
    match compression_type {
        3 => Some((Codec::Zlib, false)),
        4 => Some((Codec::Zlib, true)),
        7 => Some((Codec::Lzvn, false)),
        8 => Some((Codec::Lzvn, true)),
        11 => Some((Codec::Lzfse, false)),
        12 => Some((Codec::Lzfse, true)),
        _ => None,
    }
}

#[derive(Debug, Clone)]
enum Layout {
    /// Whole payload stored after the xattr header.
    Inline(Vec<u8>),
    /// Type 4: `(offset, size)` pairs at `table`, chunk offsets relative to
    /// `base`, chunk data must end before `end`.
    ZlibFork { base: u64, table: u64, end: u64 },
    /// Types 8/12: u32 offsets at the start of the fork.
    OffsetFork { end: u64 },
}

/// A parsed decmpfs file: header plus the location of each compressed chunk.
///
/// Parsing reads only the chunk table. Data is decoded one chunk at a time,
/// so callers can cache chunks and serve random reads.
#[derive(Debug, Clone)]
pub struct Decmpfs {
    header: Header,
    codec: Codec,
    layout: Layout,
}

impl Decmpfs {
    /// Parse the `com.apple.decmpfs` attribute value. `rsrc` is the
    /// resource fork; it is needed only for the even compression types.
    pub fn new(xattr: &[u8], rsrc: Option<&dyn ReadAt>) -> Result<Self> {
        let header = parse_header(xattr)?;
        let (codec, in_rsrc) = codec_for(header.compression_type).ok_or_else(|| {
            Error::Unsupported(format!(
                "decmpfs compression type {}",
                header.compression_type
            ))
        })?;
        let layout = if in_rsrc {
            let rsrc = rsrc.ok_or_else(|| corrupt("compressed data needs a resource fork"))?;
            let count = chunk_count(header.uncompressed_size);
            match codec {
                Codec::Zlib => zlib_fork_layout(rsrc, count)?,
                Codec::Lzvn | Codec::Lzfse => offset_fork_layout(rsrc, count)?,
            }
        } else {
            if header.uncompressed_size > MAX_INLINE_SIZE {
                return Err(corrupt("inline payload too large"));
            }
            Layout::Inline(xattr.get(HEADER_LEN..).unwrap_or_default().to_vec())
        };
        Ok(Self {
            header,
            codec,
            layout,
        })
    }

    pub fn header(&self) -> Header {
        self.header
    }

    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// Size of the decompressed file.
    pub fn uncompressed_size(&self) -> u64 {
        self.header.uncompressed_size
    }

    /// Number of independently decodable chunks. An inline payload is one
    /// chunk covering the whole file.
    pub fn chunk_count(&self) -> u64 {
        match &self.layout {
            Layout::Inline(_) => u64::from(self.header.uncompressed_size > 0),
            _ => chunk_count(self.header.uncompressed_size),
        }
    }

    /// Uncompressed byte range `(start, len)` covered by chunk `index`.
    pub fn chunk_range(&self, index: u64) -> (u64, u64) {
        let size = self.header.uncompressed_size;
        match &self.layout {
            Layout::Inline(_) => (0, if index == 0 { size } else { 0 }),
            _ => {
                let start = index.saturating_mul(CHUNK_SIZE).min(size);
                (start, (size - start).min(CHUNK_SIZE))
            }
        }
    }

    /// Index of the chunk holding uncompressed byte `offset`.
    pub fn chunk_index(&self, offset: u64) -> u64 {
        match &self.layout {
            Layout::Inline(_) => 0,
            _ => offset / CHUNK_SIZE,
        }
    }

    /// Decode chunk `index`. The result has exactly the length given by
    /// [`Decmpfs::chunk_range`].
    pub fn decode_chunk(&self, index: u64, rsrc: Option<&dyn ReadAt>) -> Result<Vec<u8>> {
        if index >= self.chunk_count() {
            return Err(corrupt("chunk index out of range"));
        }
        let (_, expected) = self.chunk_range(index);
        let expected = usize::try_from(expected).map_err(|_| corrupt("chunk too large"))?;
        match &self.layout {
            Layout::Inline(payload) => decode_block(self.codec, payload, expected),
            layout => {
                let rsrc = rsrc.ok_or_else(|| corrupt("compressed data needs a resource fork"))?;
                let (offset, len) = chunk_location(layout, rsrc, index)?;
                let mut src = vec![0u8; len as usize];
                rsrc.read_at(offset, &mut src)?;
                decode_block(self.codec, &src, expected)
            }
        }
    }

    /// Read decompressed bytes at `offset`, decoding every chunk the range
    /// touches. Returns the number of bytes read; 0 at end of file.
    pub fn read_at(&self, offset: u64, buf: &mut [u8], rsrc: Option<&dyn ReadAt>) -> Result<usize> {
        let size = self.header.uncompressed_size;
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset.saturating_add(done as u64);
            if pos >= size {
                break;
            }
            let index = self.chunk_index(pos);
            let (start, _) = self.chunk_range(index);
            let chunk = self.decode_chunk(index, rsrc)?;
            let within = (pos - start) as usize;
            let avail = chunk.get(within..).unwrap_or_default();
            let n = avail.len().min(buf.len() - done);
            if n == 0 {
                return Err(corrupt("chunk shorter than expected"));
            }
            buf[done..done + n].copy_from_slice(&avail[..n]);
            done += n;
        }
        Ok(done)
    }

    /// Decode the whole file into memory.
    pub fn decode_all(&self, rsrc: Option<&dyn ReadAt>) -> Result<Vec<u8>> {
        let size = usize::try_from(self.header.uncompressed_size)
            .map_err(|_| corrupt("file too large to decode in memory"))?;
        let mut out = Vec::new();
        for index in 0..self.chunk_count() {
            out.extend_from_slice(&self.decode_chunk(index, rsrc)?);
        }
        if out.len() != size {
            return Err(corrupt("decoded size does not match header"));
        }
        Ok(out)
    }
}

/// Cache of decoded chunks shared by the readers, keyed by
/// `(file id, chunk index)` and bounded by the total size of the chunks it
/// holds; the least recently used chunks are evicted first.
///
/// An inline payload is a single chunk of up to 64 MiB. Without a cache a
/// small read of such a file decodes the whole payload every time, so a
/// "zip bomb" in an attribute turns each 4 KiB read into a 64 MiB decode.
/// With it, each chunk is decoded once while it stays cached.
pub struct ChunkCache {
    state: Mutex<CacheState>,
}

/// `(file id, chunk index)`.
type ChunkKey = (u64, u64);

struct CacheState {
    /// Chunk and the tick of its last use.
    map: HashMap<ChunkKey, (Arc<Vec<u8>>, u64)>,
    /// Keys by tick of last use, oldest first.
    order: BTreeMap<u64, ChunkKey>,
    bytes: usize,
    max_bytes: usize,
    tick: u64,
}

/// Bookkeeping cost charged per cached chunk, so that many empty chunks
/// cannot grow the map without bound.
const CACHE_ENTRY_OVERHEAD: usize = 128;

impl ChunkCache {
    /// Default budget: 64 MiB of decoded data.
    pub const DEFAULT_BYTES: usize = 64 << 20;

    /// A cache holding at most `max_bytes` of decoded data.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(CacheState {
                map: HashMap::new(),
                order: BTreeMap::new(),
                bytes: 0,
                max_bytes,
                tick: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The cached chunk for `key`, marked as recently used.
    pub fn get(&self, key: (u64, u64)) -> Option<Arc<Vec<u8>>> {
        let mut st = self.lock();
        st.tick += 1;
        let tick = st.tick;
        let (chunk, used) = st.map.get_mut(&key)?;
        let chunk = chunk.clone();
        let old = std::mem::replace(used, tick);
        st.order.remove(&old);
        st.order.insert(tick, key);
        Some(chunk)
    }

    /// Cache `chunk` under `key`, evicting the least recently used chunks
    /// to stay within budget. A chunk larger than the whole budget is not
    /// cached.
    pub fn insert(&self, key: (u64, u64), chunk: Arc<Vec<u8>>) {
        let cost = chunk.len() + CACHE_ENTRY_OVERHEAD;
        let mut st = self.lock();
        if let Some((old, used)) = st.map.remove(&key) {
            st.order.remove(&used);
            st.bytes -= old.len() + CACHE_ENTRY_OVERHEAD;
        }
        if cost > st.max_bytes {
            return;
        }
        while st.bytes + cost > st.max_bytes {
            let Some((_, victim)) = st.order.pop_first() else {
                break;
            };
            if let Some((old, _)) = st.map.remove(&victim) {
                st.bytes -= old.len() + CACHE_ENTRY_OVERHEAD;
            }
        }
        st.tick += 1;
        let tick = st.tick;
        st.order.insert(tick, key);
        st.map.insert(key, (chunk, tick));
        st.bytes += cost;
    }

    /// The cached chunk for `key`, or the result of `decode`, cached.
    pub fn get_or_decode(
        &self,
        key: (u64, u64),
        decode: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<Arc<Vec<u8>>> {
        if let Some(c) = self.get(key) {
            return Ok(c);
        }
        let c = Arc::new(decode()?);
        self.insert(key, c.clone());
        Ok(c)
    }

    /// Bytes of decoded data held, including bookkeeping.
    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }

    /// Number of cached chunks.
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// True when no chunk is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for ChunkCache {
    fn default() -> Self {
        Self::new(Self::DEFAULT_BYTES)
    }
}

impl std::fmt::Debug for ChunkCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.lock();
        f.debug_struct("ChunkCache")
            .field("chunks", &st.map.len())
            .field("bytes", &st.bytes)
            .field("max_bytes", &st.max_bytes)
            .finish()
    }
}

/// Decode one compressed block into exactly `expected` bytes.
pub fn decode_block(codec: Codec, src: &[u8], expected: usize) -> Result<Vec<u8>> {
    let Some(&first) = src.first() else {
        return if expected == 0 {
            Ok(Vec::new())
        } else {
            Err(corrupt("empty compressed block"))
        };
    };
    let stored = match codec {
        Codec::Zlib => first & 0x0F == 0x0F,
        Codec::Lzvn => first == 0x06,
        Codec::Lzfse => first == 0x06 || first == 0xFF,
    };
    let out = if stored {
        src[1..].to_vec()
    } else {
        catch_unwind(AssertUnwindSafe(|| match codec {
            Codec::Zlib => inflate(src, expected),
            Codec::Lzvn => unlzvn(src, expected),
            Codec::Lzfse => unlzfse(src, expected),
        }))
        .map_err(|_| corrupt("decoder panicked"))??
    };
    if out.len() < expected {
        return Err(corrupt(format!(
            "{codec:?} block decoded to {} bytes, expected {expected}",
            out.len()
        )));
    }
    let mut out = out;
    out.truncate(expected);
    Ok(out)
}

fn inflate(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    flate2::read::ZlibDecoder::new(src)
        .take(expected as u64)
        .read_to_end(&mut out)
        .map_err(|e| corrupt(format!("zlib: {e}")))?;
    Ok(out)
}

fn unlzvn(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; expected];
    let n = lzvn::decode_raw_into(src, &mut out).map_err(|e| corrupt(format!("lzvn: {e}")))?;
    out.truncate(n);
    Ok(out)
}

fn unlzfse(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut decoder = lzfse_rust::LzfseRingDecoder::default();
    let mut out = Vec::with_capacity(expected);
    decoder
        .reader(src)
        .take(expected as u64)
        .read_to_end(&mut out)
        .map_err(|e| corrupt(format!("lzfse: {e}")))?;
    Ok(out)
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK_SIZE)
}

/// Validate the header of a type 4 (zlib) resource fork.
fn zlib_fork_layout(rsrc: &dyn ReadAt, count: u64) -> Result<Layout> {
    let mut head = [0u8; 16];
    rsrc.read_at(0, &mut head)?;
    let data_offset = u64::from(be_u32(&head, 0)?);
    let mut len_buf = [0u8; 8];
    rsrc.read_at(data_offset, &mut len_buf)?;
    let resource_len = u64::from(be_u32(&len_buf, 0)?);
    let blocks = u64::from(le_u32(&len_buf, 4)?);
    // Chunk offsets are relative to the chunk count field.
    let base = data_offset + 4;
    let end = base
        .checked_add(resource_len)
        .filter(|&end| end <= rsrc.len())
        .ok_or_else(|| corrupt("resource data past end of fork"))?;
    if blocks < count {
        return Err(corrupt(format!(
            "zlib fork has {blocks} chunks, file needs {count}"
        )));
    }
    if count.saturating_mul(8).saturating_add(4) > resource_len {
        return Err(corrupt("zlib chunk table past end of resource"));
    }
    Ok(Layout::ZlibFork {
        base,
        table: base + 4,
        end,
    })
}

/// Validate the offset table of a type 8/12 (LZVN, LZFSE) resource fork.
fn offset_fork_layout(rsrc: &dyn ReadAt, count: u64) -> Result<Layout> {
    let table_len = count.saturating_add(1).saturating_mul(4);
    if table_len > rsrc.len() {
        return Err(corrupt("chunk offset table past end of fork"));
    }
    let mut first = [0u8; 4];
    rsrc.read_at(0, &mut first)?;
    if u64::from(le_u32(&first, 0)?) < table_len {
        return Err(corrupt("chunk offset table overlaps chunk data"));
    }
    Ok(Layout::OffsetFork { end: rsrc.len() })
}

/// Byte range `(offset, len)` of compressed chunk `index` in the fork.
fn chunk_location(layout: &Layout, rsrc: &dyn ReadAt, index: u64) -> Result<(u64, u64)> {
    let mut entry = [0u8; 8];
    let (off, len, end) = match *layout {
        Layout::ZlibFork { base, table, end } => {
            rsrc.read_at(table + index * 8, &mut entry)?;
            let off = base + u64::from(le_u32(&entry, 0)?);
            (off, u64::from(le_u32(&entry, 4)?), end)
        }
        Layout::OffsetFork { end } => {
            rsrc.read_at(index * 4, &mut entry)?;
            let start = u64::from(le_u32(&entry, 0)?);
            let stop = u64::from(le_u32(&entry, 4)?);
            let len = stop
                .checked_sub(start)
                .ok_or_else(|| corrupt("chunk offsets not increasing"))?;
            (start, len, end)
        }
        Layout::Inline(_) => return Err(corrupt("inline payload has no chunk table")),
    };
    check_chunk(off, len, end)?;
    Ok((off, len))
}

fn check_chunk(off: u64, len: u64, end: u64) -> Result<()> {
    if len > MAX_CHUNK_INPUT {
        return Err(corrupt("compressed chunk too large"));
    }
    match off.checked_add(len) {
        Some(e) if e <= end => Ok(()),
        _ => Err(corrupt("compressed chunk past end of fork")),
    }
}

fn corrupt(msg: impl Into<String>) -> Error {
    Error::Corrupt(format!("decmpfs: {}", msg.into()))
}

fn field<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    b.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("structure truncated"))
}

fn le_u32(b: &[u8], off: usize) -> Result<u32> {
    field(b, off).map(u32::from_le_bytes)
}

fn le_u64(b: &[u8], off: usize) -> Result<u64> {
    field(b, off).map(u64::from_le_bytes)
}

fn be_u32(b: &[u8], off: usize) -> Result<u32> {
    field(b, off).map(u32::from_be_bytes)
}

#[cfg(test)]
mod tests;
