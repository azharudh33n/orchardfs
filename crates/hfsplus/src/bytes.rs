//! Bounds-checked big-endian field access. Every on-disk value goes through
//! these helpers, so a short or corrupt structure becomes `Error::Corrupt`
//! instead of a panic.

use std::io;

use orchardfs_vfs::{BlockDevice, Error, Result};

pub(crate) fn corrupt(msg: impl Into<String>) -> Error {
    Error::Corrupt(msg.into())
}

pub(crate) fn field<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    off.checked_add(N)
        .and_then(|end| b.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| corrupt("structure truncated"))
}

pub(crate) fn u8_at(b: &[u8], off: usize) -> Result<u8> {
    b.get(off)
        .copied()
        .ok_or_else(|| corrupt("structure truncated"))
}

pub(crate) fn be_u16(b: &[u8], off: usize) -> Result<u16> {
    field(b, off).map(u16::from_be_bytes)
}

pub(crate) fn be_u32(b: &[u8], off: usize) -> Result<u32> {
    field(b, off).map(u32::from_be_bytes)
}

pub(crate) fn be_u64(b: &[u8], off: usize) -> Result<u64> {
    field(b, off).map(u64::from_be_bytes)
}

/// `b[off..off + len]`, or `Corrupt`.
pub(crate) fn slice(b: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| b.get(off..end))
        .ok_or_else(|| corrupt("structure truncated"))
}

/// Big-endian UTF-16 code units from raw bytes (odd trailing byte ignored).
pub(crate) fn utf16_units(b: &[u8]) -> impl Iterator<Item = u16> + '_ {
    b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]))
}

/// Device read where running past the end of the device means the volume
/// structures point outside the volume.
pub(crate) fn dev_read(dev: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<()> {
    dev.read_exact_at(offset, buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            corrupt(format!(
                "read of {} bytes at offset {offset} is past the end of the volume",
                buf.len()
            ))
        } else {
            Error::Io(e)
        }
    })
}
