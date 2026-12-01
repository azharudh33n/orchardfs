//! Catalog file keys and records (TN1150 "Catalog File").

use std::cmp::Ordering;

use orchardfs_vfs::Result;

use crate::bytes::{be_u16, be_u32, corrupt, field, slice, u8_at, utf16_units};
use crate::unicode;
use crate::volume::ForkData;

pub const REC_FOLDER: u16 = 1;
pub const REC_FILE: u16 = 2;
pub const REC_FOLDER_THREAD: u16 = 3;
pub const REC_FILE_THREAD: u16 = 4;

pub const ROOT_FOLDER_ID: u32 = 2;

pub const FINDER_INVISIBLE: u16 = 0x4000;

pub const fn four_cc(s: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*s)
}
pub const HARD_LINK_TYPE: u32 = four_cc(b"hlnk");
pub const HFS_PLUS_CREATOR: u32 = four_cc(b"hfs+");
pub const DIR_LINK_TYPE: u32 = four_cc(b"fdrp");
pub const DIR_LINK_CREATOR: u32 = four_cc(b"MACS");
pub const SYMLINK_TYPE: u32 = four_cc(b"slnk");
pub const SYMLINK_CREATOR: u32 = four_cc(b"rhap");

/// Catalog key: `parentID` then the name (length-prefixed UTF-16BE).
pub fn parse_key(key: &[u8]) -> Result<(u32, &[u8])> {
    let parent = be_u32(key, 0)?;
    let len = usize::from(be_u16(key, 4)?);
    if len > 255 {
        return Err(corrupt("catalog name longer than 255 units"));
    }
    Ok((parent, slice(key, 6, len * 2)?))
}

/// Order a record key relative to the target `(parent, name)`.
pub fn compare_key(
    key: &[u8],
    parent: u32,
    name: &[u16],
    case_sensitive: bool,
) -> Result<Ordering> {
    let (key_parent, key_name) = parse_key(key)?;
    Ok(key_parent.cmp(&parent).then_with(|| {
        unicode::compare(utf16_units(key_name), name.iter().copied(), case_sensitive)
    }))
}

/// `HFSPlusBSDInfo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct BsdInfo {
    pub owner_id: u32,
    pub group_id: u32,
    pub owner_flags: u8,
    pub file_mode: u16,
    /// `iNodeNum` (links), `linkCount` (indirect nodes) or `rawDevice`.
    pub special: u32,
}

/// A folder or file record. Folders have empty forks.
#[derive(Debug, Clone)]
pub struct Entry {
    pub is_folder: bool,
    pub id: u32,
    pub create_date: u32,
    pub content_mod_date: u32,
    pub attribute_mod_date: u32,
    pub access_date: u32,
    pub bsd: BsdInfo,
    /// `FileInfo` / `FolderInfo` (Finder user info).
    pub user_info: [u8; 16],
    /// `ExtendedFileInfo` / `ExtendedFolderInfo`.
    pub finder_info: [u8; 16],
    pub data: ForkData,
    pub rsrc: ForkData,
}

impl Entry {
    pub fn file_type(&self) -> u32 {
        if self.is_folder {
            0
        } else {
            be_u32(&self.user_info, 0).unwrap_or(0)
        }
    }

    pub fn creator(&self) -> u32 {
        if self.is_folder {
            0
        } else {
            be_u32(&self.user_info, 4).unwrap_or(0)
        }
    }

    pub fn finder_flags(&self) -> u16 {
        be_u16(&self.user_info, 8).unwrap_or(0)
    }

    pub fn is_file_hard_link(&self) -> bool {
        !self.is_folder && self.file_type() == HARD_LINK_TYPE && self.creator() == HFS_PLUS_CREATOR
    }

    pub fn is_dir_hard_link(&self) -> bool {
        !self.is_folder && self.file_type() == DIR_LINK_TYPE && self.creator() == DIR_LINK_CREATOR
    }
}

pub enum Record {
    Entry(Box<Entry>),
    Thread { parent: u32, name: Vec<u16> },
}

pub fn record_type(data: &[u8]) -> Result<u16> {
    be_u16(data, 0)
}

pub fn parse_record(data: &[u8]) -> Result<Record> {
    let kind = record_type(data)?;
    match kind {
        REC_FOLDER | REC_FILE => parse_entry(data).map(|e| Record::Entry(Box::new(e))),
        REC_FOLDER_THREAD | REC_FILE_THREAD => {
            let parent = be_u32(data, 4)?;
            let len = usize::from(be_u16(data, 8)?);
            if len > 255 {
                return Err(corrupt("thread name longer than 255 units"));
            }
            let name = utf16_units(slice(data, 10, len * 2)?).collect();
            Ok(Record::Thread { parent, name })
        }
        other => Err(corrupt(format!("unknown catalog record type {other}"))),
    }
}

fn parse_entry(d: &[u8]) -> Result<Entry> {
    let is_folder = record_type(d)? == REC_FOLDER;
    let bsd = BsdInfo {
        owner_id: be_u32(d, 32)?,
        group_id: be_u32(d, 36)?,
        owner_flags: u8_at(d, 41)?,
        file_mode: be_u16(d, 42)?,
        special: be_u32(d, 44)?,
    };
    let (data, rsrc) = if is_folder {
        (ForkData::default(), ForkData::default())
    } else {
        (
            ForkData::parse(slice(d, 88, 80)?)?,
            ForkData::parse(slice(d, 168, 80)?)?,
        )
    };
    Ok(Entry {
        is_folder,
        id: be_u32(d, 8)?,
        create_date: be_u32(d, 12)?,
        content_mod_date: be_u32(d, 16)?,
        attribute_mod_date: be_u32(d, 20)?,
        access_date: be_u32(d, 24)?,
        bsd,
        user_info: field(d, 48)?,
        finder_info: field(d, 64)?,
        data,
        rsrc,
    })
}
