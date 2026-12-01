//! Bounds-checked little-endian field access for untrusted on-disk data.

use orchardfs_vfs::{Error, Result};

pub(crate) fn corrupt(msg: impl Into<String>) -> Error {
    Error::Corrupt(msg.into())
}

/// `b[off..off + len]`, or `Error::Corrupt` when the range is outside `b`.
pub(crate) fn slice(b: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| b.get(off..end))
        .ok_or_else(|| corrupt(format!("field {off}+{len} outside {}-byte buffer", b.len())))
}

fn array<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    let s = slice(b, off, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Ok(out)
}

pub(crate) fn u16_at(b: &[u8], off: usize) -> Result<u16> {
    array(b, off).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    array(b, off).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> Result<u64> {
    array(b, off).map(u64::from_le_bytes)
}

pub(crate) fn uuid_at(b: &[u8], off: usize) -> Result<[u8; 16]> {
    array(b, off)
}

/// Decode a null-terminated (or unterminated) UTF-8 name. Invalid UTF-8 is
/// replaced, never rejected, so a damaged name does not hide its entry.
pub(crate) fn c_string(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_rejects() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(u16_at(&b, 0).unwrap(), 0x0201);
        assert_eq!(u32_at(&b, 1).unwrap(), 0x0504_0302);
        assert_eq!(u64_at(&b, 1).unwrap(), 0x0908_0706_0504_0302);
        assert!(u64_at(&b, 2).is_err());
        assert!(slice(&b, usize::MAX, 2).is_err());
        assert_eq!(c_string(b"abc\0def"), "abc");
        assert_eq!(c_string(b"abc"), "abc");
    }
}
