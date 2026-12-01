//! File-system tree records (keys and values of the volume's root tree).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orchardfs_vfs::{FileKind, Result};

use crate::bytes::{c_string, corrupt, slice, u16_at, u32_at, u64_at};

pub(crate) const OBJ_ID_MASK: u64 = 0x0fff_ffff_ffff_ffff;
pub(crate) const OBJ_TYPE_SHIFT: u32 = 60;

pub(crate) const APFS_TYPE_SNAP_METADATA: u8 = 1;
pub(crate) const APFS_TYPE_INODE: u8 = 3;
pub(crate) const APFS_TYPE_XATTR: u8 = 4;
pub(crate) const APFS_TYPE_SIBLING_LINK: u8 = 5;
pub(crate) const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub(crate) const APFS_TYPE_DIR_REC: u8 = 9;

const INO_EXT_TYPE_NAME: u8 = 4;
const INO_EXT_TYPE_DSTREAM: u8 = 8;

pub(crate) const XATTR_DATA_STREAM: u16 = 0x0001;
pub(crate) const XATTR_DATA_EMBEDDED: u16 = 0x0002;
pub(crate) const XATTR_FILE_SYSTEM_OWNED: u16 = 0x0004;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

const DT_DIR: u16 = 4;
const DT_REG: u16 = 8;
const DT_LNK: u16 = 10;
const DREC_TYPE_MASK: u16 = 0x000f;

const J_FILE_EXTENT_LEN_MASK: u64 = 0x00ff_ffff_ffff_ffff;
const J_DREC_LEN_MASK: u32 = 0x0000_03ff;
pub(crate) const J_DREC_HASH_SHIFT: u32 = 10;

/// `(object id, record type)` of a `j_key_t`.
pub(crate) fn jkey(key: &[u8]) -> Result<(u64, u8)> {
    let v = u64_at(key, 0)?;
    Ok((v & OBJ_ID_MASK, (v >> OBJ_TYPE_SHIFT) as u8))
}

/// Pack an object id and record type into a `j_key_t` header value.
#[cfg(test)]
pub(crate) fn jkey_raw(oid: u64, kind: u8) -> u64 {
    (oid & OBJ_ID_MASK) | (u64::from(kind) << OBJ_TYPE_SHIFT)
}

pub(crate) fn ns_to_time(ns: u64) -> Option<SystemTime> {
    (ns != 0).then(|| UNIX_EPOCH + Duration::from_nanos(ns))
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Dstream {
    pub size: u64,
    pub alloced_size: u64,
}

fn parse_dstream(b: &[u8]) -> Result<Dstream> {
    Ok(Dstream {
        size: u64_at(b, 0)?,
        alloced_size: u64_at(b, 8)?,
    })
}

/// Iterate `(type, data)` of an `xf_blob_t`.
fn xfields(b: &[u8]) -> Result<Vec<(u8, &[u8])>> {
    if b.is_empty() {
        return Ok(Vec::new());
    }
    let n = usize::from(u16_at(b, 0)?);
    let mut out = Vec::with_capacity(n);
    let mut data = 4 + 4 * n;
    for i in 0..n {
        let m = 4 + 4 * i;
        let x_type = slice(b, m, 1)?[0];
        let size = usize::from(u16_at(b, m + 2)?);
        out.push((x_type, slice(b, data, size)?));
        data = data
            .checked_add(size.div_ceil(8) * 8)
            .ok_or_else(|| corrupt("extended field overflow"))?;
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub(crate) struct Inode {
    pub id: u64,
    pub private_id: u64,
    pub create_time: u64,
    pub mod_time: u64,
    pub change_time: u64,
    pub access_time: u64,
    pub nchildren_or_nlink: i32,
    pub bsd_flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub name: Option<String>,
    pub dstream: Option<Dstream>,
}

impl Inode {
    pub const FIXED_SIZE: usize = 92;

    pub fn parse(id: u64, v: &[u8]) -> Result<Self> {
        if v.len() < Self::FIXED_SIZE {
            return Err(corrupt(format!(
                "inode {id:#x} record is {} bytes",
                v.len()
            )));
        }
        let mut ino = Inode {
            id,
            private_id: u64_at(v, 8)?,
            create_time: u64_at(v, 16)?,
            mod_time: u64_at(v, 24)?,
            change_time: u64_at(v, 32)?,
            access_time: u64_at(v, 40)?,
            nchildren_or_nlink: u32_at(v, 56)? as i32,
            bsd_flags: u32_at(v, 68)?,
            uid: u32_at(v, 72)?,
            gid: u32_at(v, 76)?,
            mode: u16_at(v, 80)?,
            name: None,
            dstream: None,
        };
        for (t, data) in xfields(&v[Self::FIXED_SIZE..])? {
            match t {
                INO_EXT_TYPE_NAME => ino.name = Some(c_string(data)),
                INO_EXT_TYPE_DSTREAM => ino.dstream = Some(parse_dstream(data)?),
                _ => {}
            }
        }
        Ok(ino)
    }

    pub fn kind(&self) -> FileKind {
        match self.mode & S_IFMT {
            S_IFDIR => FileKind::Directory,
            S_IFREG => FileKind::File,
            S_IFLNK => FileKind::Symlink,
            _ => FileKind::Other,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DirRecord {
    pub name: String,
    pub file_id: u64,
    pub kind: FileKind,
}

impl DirRecord {
    /// Parse a directory record. `hashed` says which key layout the volume
    /// uses; if the key length contradicts it, the other layout is tried.
    pub fn parse(key: &[u8], val: &[u8], hashed: bool) -> Result<Self> {
        let name = parse_drec_name(key, hashed).or_else(|_| parse_drec_name(key, !hashed))?;
        let file_id = u64_at(val, 0)?;
        let flags = u16_at(val, 16)?;
        let kind = match flags & DREC_TYPE_MASK {
            DT_DIR => FileKind::Directory,
            DT_REG => FileKind::File,
            DT_LNK => FileKind::Symlink,
            _ => FileKind::Other,
        };
        Ok(Self {
            name,
            file_id,
            kind,
        })
    }
}

fn parse_drec_name(key: &[u8], hashed: bool) -> Result<String> {
    if hashed {
        let lh = u32_at(key, 8)?;
        let len = (lh & J_DREC_LEN_MASK) as usize;
        if key.len() != 12 + len {
            return Err(corrupt("hashed directory key length mismatch"));
        }
        Ok(c_string(slice(key, 12, len)?))
    } else {
        let len = usize::from(u16_at(key, 8)?);
        if key.len() != 10 + len {
            return Err(corrupt("directory key length mismatch"));
        }
        Ok(c_string(slice(key, 10, len)?))
    }
}

/// 22-bit hash of a hashed directory key, without parsing the name.
pub(crate) fn drec_key_hash(key: &[u8]) -> Result<u32> {
    Ok(u32_at(key, 8)? >> J_DREC_HASH_SHIFT)
}

#[derive(Debug, Clone)]
pub(crate) enum XattrData {
    Embedded(Vec<u8>),
    Stream { oid: u64, size: u64 },
}

#[derive(Debug, Clone)]
pub(crate) struct Xattr {
    pub name: String,
    pub flags: u16,
    pub data: XattrData,
}

impl Xattr {
    pub fn parse(key: &[u8], val: &[u8]) -> Result<Self> {
        let name_len = usize::from(u16_at(key, 8)?);
        let name = c_string(slice(key, 10, name_len)?);
        let flags = u16_at(val, 0)?;
        let len = usize::from(u16_at(val, 2)?);
        let data = if flags & XATTR_DATA_EMBEDDED != 0 {
            XattrData::Embedded(slice(val, 4, len)?.to_vec())
        } else if flags & XATTR_DATA_STREAM != 0 {
            // j_xattr_dstream_t: xattr_obj_id, then j_dstream_t.
            XattrData::Stream {
                oid: u64_at(val, 4)?,
                size: u64_at(val, 12)?,
            }
        } else {
            return Err(corrupt(format!(
                "xattr {name:?} has neither embedded nor stream data"
            )));
        };
        Ok(Self { name, flags, data })
    }
}

/// One file extent: `len` bytes at logical offset `logical`, stored at
/// physical block `phys` (0 = sparse hole).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Extent {
    pub logical: u64,
    pub len: u64,
    pub phys: u64,
    /// AES-XTS tweak (data-unit number) of the extent's first 512 bytes on
    /// encrypted volumes (`APFS_FS_ONEKEY`); `None` when not recorded.
    pub crypto_id: Option<u64>,
}

impl Extent {
    /// From a `j_file_extent_key_t` / `j_file_extent_val_t` pair.
    pub fn parse_fs(key: &[u8], val: &[u8]) -> Result<Self> {
        Ok(Self {
            logical: u64_at(key, 8)?,
            len: u64_at(val, 0)? & J_FILE_EXTENT_LEN_MASK,
            phys: u64_at(val, 8)?,
            crypto_id: u64_at(val, 16).ok(),
        })
    }

    /// From a `fext_tree_key_t` / `fext_tree_val_t` pair (sealed volumes).
    pub fn parse_fext(key: &[u8], val: &[u8]) -> Result<Self> {
        Ok(Self {
            logical: u64_at(key, 8)?,
            len: u64_at(val, 0)? & J_FILE_EXTENT_LEN_MASK,
            phys: u64_at(val, 8)?,
            crypto_id: None,
        })
    }
}

/// A hard-link sibling: one of the names of an inode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingLink {
    pub sibling_id: u64,
    pub parent_id: u64,
    pub name: String,
}

impl SiblingLink {
    pub(crate) fn parse(key: &[u8], val: &[u8]) -> Result<Self> {
        let len = usize::from(u16_at(val, 8)?);
        Ok(Self {
            sibling_id: u64_at(key, 8)?,
            parent_id: u64_at(val, 0)?,
            name: c_string(slice(val, 10, len)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfields_alignment_and_bounds() {
        // Two fields: type 4 size 3 ("ab\0"), type 8 size 16.
        let mut b = vec![];
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&(8u16 + 16).to_le_bytes());
        b.extend_from_slice(&[4, 0, 3, 0, 8, 0, 16, 0]);
        b.extend_from_slice(b"ab\0\0\0\0\0\0");
        b.extend_from_slice(&5u64.to_le_bytes());
        b.extend_from_slice(&6u64.to_le_bytes());
        let f = xfields(&b).unwrap();
        assert_eq!(f[0], (4, &b"ab\0"[..]));
        assert_eq!(parse_dstream(f[1].1).unwrap().size, 5);
        b.truncate(b.len() - 1);
        assert!(xfields(&b).is_err());
    }

    #[test]
    fn drec_layout_fallback() {
        let mut plain = jkey_raw(2, APFS_TYPE_DIR_REC).to_le_bytes().to_vec();
        plain.extend_from_slice(&3u16.to_le_bytes());
        plain.extend_from_slice(b"ab\0");
        let mut val = 77u64.to_le_bytes().to_vec();
        val.extend_from_slice(&0u64.to_le_bytes());
        val.extend_from_slice(&DT_REG.to_le_bytes());
        let r = DirRecord::parse(&plain, &val, true).unwrap();
        assert_eq!(
            (r.name.as_str(), r.file_id, r.kind),
            ("ab", 77, FileKind::File)
        );
    }
}
