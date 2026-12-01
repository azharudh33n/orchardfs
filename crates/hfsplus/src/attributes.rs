//! Attributes file records (extended attributes).
//!
//! Key: `pad u16, fileID u32, startBlock u32, nameLength u16, name UTF-16BE`.
//! Records: inline data (0x10: type, 8 reserved bytes, size u32, data),
//! fork data (0x20: type, reserved u32, `HFSPlusForkData`) and extents
//! (0x30: type, reserved u32, eight extents) for forks with more than eight
//! extents. TN1150 leaves the key and inline record undefined; this follows
//! the layout Mac OS X uses.

use orchardfs_vfs::Result;

use crate::bytes::{be_u16, be_u32, corrupt, slice, utf16_units};
use crate::volume::{parse_extents, Extent, ForkData};

pub const ATTR_INLINE: u32 = 0x10;
pub const ATTR_FORK: u32 = 0x20;
pub const ATTR_EXTENTS: u32 = 0x30;

pub struct Key {
    pub file_id: u32,
    pub start_block: u32,
    pub name: String,
}

pub fn key_file_id(key: &[u8]) -> Result<u32> {
    be_u32(key, 2)
}

pub fn parse_key(key: &[u8]) -> Result<Key> {
    let len = usize::from(be_u16(key, 10)?);
    if len > 127 {
        return Err(corrupt("attribute name longer than 127 units"));
    }
    let units: Vec<u16> = utf16_units(slice(key, 12, len * 2)?).collect();
    Ok(Key {
        file_id: key_file_id(key)?,
        start_block: be_u32(key, 6)?,
        name: String::from_utf16_lossy(&units),
    })
}

pub enum Value {
    Inline(Vec<u8>),
    Fork(ForkData),
    Extents([Extent; 8]),
    /// Record type this reader does not know; TN1150 says to ignore it.
    Unknown,
}

pub fn parse_value(data: &[u8]) -> Result<Value> {
    Ok(match be_u32(data, 0)? {
        ATTR_INLINE => {
            let size = be_u32(data, 12)? as usize;
            Value::Inline(slice(data, 16, size)?.to_vec())
        }
        ATTR_FORK => Value::Fork(ForkData::parse(slice(data, 8, 80)?)?),
        ATTR_EXTENTS => Value::Extents(parse_extents(slice(data, 8, 64)?)?),
        _ => Value::Unknown,
    })
}
