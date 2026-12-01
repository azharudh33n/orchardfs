//! Volume header and fork data (TN1150 "Volume Header", "Fork Data Structure").

use orchardfs_vfs::{BlockDevice, Result};

use crate::bytes::{be_u16, be_u32, be_u64, corrupt, dev_read, field, slice};

pub const SIG_HFSPLUS: u16 = 0x482B; // 'H+'
pub const SIG_HFSX: u16 = 0x4858; // 'HX'
pub const VOLUME_JOURNALED: u32 = 1 << 13;
const HEADER_OFFSET: u64 = 1024;
const HEADER_LEN: usize = 512;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    pub start: u32,
    pub count: u32,
}

/// `HFSPlusExtentRecord`: eight extents, 64 bytes.
pub fn parse_extents(b: &[u8]) -> Result<[Extent; 8]> {
    let mut out = [Extent::default(); 8];
    for (i, e) in out.iter_mut().enumerate() {
        e.start = be_u32(b, i * 8)?;
        e.count = be_u32(b, i * 8 + 4)?;
    }
    Ok(out)
}

/// `HFSPlusForkData`, 80 bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForkData {
    pub logical_size: u64,
    pub total_blocks: u32,
    pub extents: [Extent; 8],
}

impl ForkData {
    pub fn parse(b: &[u8]) -> Result<Self> {
        Ok(Self {
            logical_size: be_u64(b, 0)?,
            total_blocks: be_u32(b, 12)?,
            extents: parse_extents(slice(b, 16, 64)?)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct VolumeHeader {
    pub signature: u16,
    pub attributes: u32,
    pub last_mounted_version: u32,
    pub journal_info_block: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub finder_info: [u8; 32],
    pub extents_file: ForkData,
    pub catalog_file: ForkData,
    pub attributes_file: ForkData,
}

impl VolumeHeader {
    pub fn parse(b: &[u8]) -> Result<Self> {
        let signature = be_u16(b, 0)?;
        let version = be_u16(b, 2)?;
        if signature != SIG_HFSPLUS && signature != SIG_HFSX {
            return Err(corrupt(format!(
                "volume header signature 0x{signature:04x} is not H+ or HX"
            )));
        }
        if version != 4 && version != 5 {
            return Err(corrupt(format!("volume header version {version}")));
        }
        let vh = Self {
            signature,
            attributes: be_u32(b, 4)?,
            last_mounted_version: be_u32(b, 8)?,
            journal_info_block: be_u32(b, 12)?,
            block_size: be_u32(b, 40)?,
            total_blocks: be_u32(b, 44)?,
            free_blocks: be_u32(b, 48)?,
            finder_info: field(b, 80)?,
            extents_file: ForkData::parse(slice(b, 192, 80)?)?,
            catalog_file: ForkData::parse(slice(b, 272, 80)?)?,
            attributes_file: ForkData::parse(slice(b, 352, 80)?)?,
        };
        if !vh.block_size.is_power_of_two() || !(512..=(1 << 24)).contains(&vh.block_size) {
            return Err(corrupt(format!("block size {}", vh.block_size)));
        }
        if vh.total_blocks == 0 || vh.catalog_file.logical_size == 0 {
            return Err(corrupt("volume header describes an empty volume"));
        }
        Ok(vh)
    }

    pub fn is_hfsx(&self) -> bool {
        self.signature == SIG_HFSX
    }

    pub fn journaled(&self) -> bool {
        self.attributes & VOLUME_JOURNALED != 0
    }

    /// 64-bit volume identifier the Finder stores in `finderInfo[6..8]`.
    pub fn volume_id(&self) -> u64 {
        be_u64(&self.finder_info, 24).unwrap_or(0)
    }
}

/// Read the primary volume header, falling back to the alternate one (1024
/// bytes before the end of the volume) when the primary is invalid.
pub fn read_volume_header(
    dev: &dyn BlockDevice,
    warnings: &mut Vec<String>,
) -> Result<VolumeHeader> {
    let primary = read_at(dev, HEADER_OFFSET);
    let err = match primary {
        Ok(vh) => return Ok(vh),
        Err(e) => e,
    };
    let alt = dev
        .size()
        .checked_sub(HEADER_OFFSET)
        .filter(|&off| off > HEADER_OFFSET)
        .ok_or_else(|| {
            corrupt(format!(
                "primary volume header invalid ({err}); volume too small for alternate"
            ))
        })?;
    let vh = read_at(dev, alt).map_err(|alt_err| {
        corrupt(format!(
            "primary volume header invalid ({err}); alternate also invalid ({alt_err})"
        ))
    })?;
    warnings.push(format!(
        "primary volume header invalid ({err}); using alternate volume header"
    ));
    Ok(vh)
}

pub fn read_at(dev: &dyn BlockDevice, offset: u64) -> Result<VolumeHeader> {
    let mut buf = [0u8; HEADER_LEN];
    dev_read(dev, offset, &mut buf)?;
    VolumeHeader::parse(&buf)
}
