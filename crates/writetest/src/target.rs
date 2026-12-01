//! Test images and the engines that open them.

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use orchardfs_hfsplus::HfsPlus;
use orchardfs_partition::VolumeKind;
use orchardfs_vfs::{BlockDevice, Filesystem, FilesystemMut, SubDevice, WritableBlockDevice};

use crate::device::MemDisk;
use crate::model::Model;
use crate::names::NameRules;
use crate::reffs::{self, RefFs, RefOptions};
use crate::tree;

/// The filesystem implementation under test.
#[derive(Debug, Clone, Copy)]
pub enum Engine {
    /// The in-crate reference filesystem (harness self-test).
    Reference(RefOptions),
    /// Orchard's HFS+ writer (needs the `hfsplus-write` feature).
    HfsPlus,
}

/// A base disk image plus everything needed to test writes on it.
pub struct Image {
    pub name: String,
    pub engine: Engine,
    base: Arc<Vec<u8>>,
    pub vol_offset: u64,
    pub vol_len: u64,
    pub rules: NameRules,
    /// Volume header says journaled (HFS+ attribute bit 13).
    pub journaled: bool,
    /// "hfsplus", "hfsx" or "reference" (manifest `fs`).
    pub fs_name: &'static str,
    pub label: String,
    pub free_bytes: u64,
    /// The tree as the read-only reader shows it before any write.
    pub initial: Model,
}

/// True when the writer is compiled in.
pub fn hfsplus_writer_available() -> bool {
    cfg!(feature = "hfsplus-write")
}

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

/// Read a raw image, or a gzip of one (`.gz`).
pub fn read_image_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let f = BufReader::new(File::open(path)?);
    if path.extension().is_some_and(|e| e == "gz") {
        flate2::bufread::MultiGzDecoder::new(f).read_to_end(&mut out)?;
    } else {
        let mut f = f;
        f.read_to_end(&mut out)?;
    }
    Ok(out)
}

impl Image {
    /// An HFS+ / HFSX disk image (partitioned or bare) in memory.
    pub fn hfs(name: &str, disk: Vec<u8>) -> Result<Self, String> {
        let base = Arc::new(disk);
        let probe = MemDisk::new(base.clone());
        let found = orchardfs_partition::scan(&probe).map_err(|e| format!("{name}: {e}"))?;
        let vol = found
            .iter()
            .find(|v| matches!(v.kind, VolumeKind::HfsPlus | VolumeKind::Hfsx))
            .ok_or_else(|| format!("{name}: no HFS+ volume found"))?;
        let dev: Arc<dyn BlockDevice> = Arc::new(
            SubDevice::new(Arc::new(MemDisk::new(base.clone())), vol.offset, vol.len)
                .map_err(|e| e.to_string())?,
        );
        let fs = HfsPlus::open(dev.clone()).map_err(|e| format!("{name}: open: {e}"))?;
        let info = fs.volume_info();
        let rules = NameRules::from_case_sensitive(info.case_sensitive);
        let initial = tree::load_model(&fs, rules).map_err(|e| format!("{name}: {e}"))?;
        let mut vh = [0u8; 8];
        dev.read_exact_at(1024, &mut vh)
            .map_err(|e| e.to_string())?;
        let attributes = u32::from_be_bytes(vh[4..8].try_into().unwrap());
        Ok(Self {
            name: name.to_string(),
            engine: Engine::HfsPlus,
            base,
            vol_offset: vol.offset,
            vol_len: vol.len,
            rules,
            journaled: attributes & (1 << 13) != 0,
            fs_name: if vh[..2] == *b"HX" { "hfsx" } else { "hfsplus" },
            label: info.label,
            free_bytes: info.free_bytes,
            initial,
        })
    }

    pub fn hfs_file(path: &Path) -> Result<Self, String> {
        let name = path
            .file_name()
            .map(|n| {
                n.to_string_lossy()
                    .trim_end_matches(".gz")
                    .trim_end_matches(".img")
                    .to_string()
            })
            .unwrap_or_default();
        let disk = read_image_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::hfs(&name, disk)
    }

    /// `tests/fixtures/<name>.img.gz`, or `None` when it is not checked out.
    pub fn fixture(name: &str) -> Result<Option<Self>, String> {
        let path = fixtures_dir().join(format!("{name}.img.gz"));
        if !path.exists() {
            return Ok(None);
        }
        let disk = read_image_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::hfs(name, disk).map(Some)
    }

    /// A reference volume holding `initial`, with room for `growth` bytes.
    pub fn reference(name: &str, initial: Model, opts: RefOptions, growth: u64) -> Self {
        let size = reffs::device_size(&initial, growth);
        let disk = MemDisk::new(Arc::new(vec![0u8; size as usize]));
        RefFs::format(&disk, &initial).expect("reference volume fits");
        let rules = initial.rules;
        Self {
            name: name.to_string(),
            engine: Engine::Reference(opts),
            base: Arc::new(disk.to_vec()),
            vol_offset: 0,
            vol_len: size,
            rules,
            journaled: true,
            fs_name: "reference",
            label: "REFERENCE".into(),
            free_bytes: growth * 2,
            initial,
        }
    }

    /// The same image tested with another engine (e.g. a buggy reference).
    pub fn with_engine(&self, engine: Engine) -> Self {
        Self {
            name: self.name.clone(),
            engine,
            base: self.base.clone(),
            vol_offset: self.vol_offset,
            vol_len: self.vol_len,
            rules: self.rules,
            journaled: self.journaled,
            fs_name: self.fs_name,
            label: self.label.clone(),
            free_bytes: self.free_bytes,
            initial: self.initial.clone(),
        }
    }

    pub fn base_bytes(&self) -> &Arc<Vec<u8>> {
        &self.base
    }

    /// A private copy-on-write disk with the base image.
    pub fn fresh_disk(&self) -> Arc<MemDisk> {
        Arc::new(MemDisk::new(self.base.clone()))
    }

    /// The volume window of `disk`.
    pub fn volume_of(&self, disk: &Arc<MemDisk>) -> Arc<dyn WritableBlockDevice> {
        Arc::new(
            SubDevice::new(disk.clone(), self.vol_offset, self.vol_len)
                .expect("volume inside disk"),
        )
    }

    pub fn open_rw(
        &self,
        dev: Arc<dyn WritableBlockDevice>,
    ) -> orchardfs_vfs::Result<Box<dyn FilesystemMut>> {
        match self.engine {
            Engine::Reference(opts) => Ok(Box::new(RefFs::open(dev, opts)?)),
            Engine::HfsPlus => open_hfsplus_writable(dev),
        }
    }

    /// Open read-only, as Orchard does for a mount (journal replayed in
    /// memory). Returns the reader's warnings.
    pub fn open_ro(
        &self,
        dev: Arc<dyn BlockDevice>,
    ) -> orchardfs_vfs::Result<(Box<dyn Filesystem>, Vec<String>)> {
        match self.engine {
            Engine::Reference(opts) => {
                let fs = RefFs::open_read_only(dev, opts)?;
                let w = fs.warnings();
                Ok((Box::new(fs), w))
            }
            Engine::HfsPlus => {
                let fs = HfsPlus::open(dev)?;
                let w = fs.warnings().to_vec();
                Ok((Box::new(fs), w))
            }
        }
    }

    pub fn is_hfs(&self) -> bool {
        matches!(self.engine, Engine::HfsPlus)
    }
}

#[cfg(feature = "hfsplus-write")]
fn open_hfsplus_writable(
    dev: Arc<dyn WritableBlockDevice>,
) -> orchardfs_vfs::Result<Box<dyn FilesystemMut>> {
    Ok(Box::new(HfsPlus::open_writable(dev)?))
}

#[cfg(not(feature = "hfsplus-write"))]
fn open_hfsplus_writable(
    _: Arc<dyn WritableBlockDevice>,
) -> orchardfs_vfs::Result<Box<dyn FilesystemMut>> {
    Err(orchardfs_vfs::Error::Unsupported(
        "orchardfs-writetest built without the hfsplus-write feature".into(),
    ))
}
