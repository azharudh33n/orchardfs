//! Metadata store: the device plus in-memory dirty metadata units.
//!
//! Every metadata change (volume header, allocation bitmap, B-tree nodes)
//! is made here, never on the device directly. Changes of the running
//! operation live in `txn`; finished operations move to `pending`; a commit
//! writes `pending` to the journal / in place and clears it. Reads (by the
//! writer and by the read-only reader) see device + pending + txn.
//!
//! File data does not go through the maps: it is written to the device at
//! once ([`Store::write_data`]), always before the metadata that makes it
//! reachable is committed. A data write that overlaps a dirty metadata unit
//! is refused (it would mean the allocator handed out a metadata block).

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use orchardfs_vfs::{BlockDevice, Error, Result, WritableBlockDevice};

use crate::bytes::corrupt;

type Units = BTreeMap<u64, Box<[u8]>>;

#[derive(Default)]
struct Maps {
    pending: Units,
    txn: Units,
}

pub(crate) struct Store {
    dev: Arc<dyn WritableBlockDevice>,
    /// Size of one metadata unit (512, or the journal block size).
    unit: u64,
    size: u64,
    maps: RwLock<Maps>,
}

fn io_err(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        corrupt("write past the end of the volume")
    } else {
        Error::Io(e)
    }
}

fn overlay(map: &Units, unit: u64, offset: u64, buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    let end = offset + buf.len() as u64;
    for (&u, data) in map.range(offset / unit..=(end - 1) / unit) {
        let u_start = u * unit;
        let from = offset.max(u_start);
        let to = end.min(u_start + unit);
        buf[(from - offset) as usize..(to - offset) as usize]
            .copy_from_slice(&data[(from - u_start) as usize..(to - u_start) as usize]);
    }
}

impl Store {
    pub fn new(dev: Arc<dyn WritableBlockDevice>, unit: u64) -> Self {
        let size = dev.size();
        Self {
            dev,
            unit,
            size,
            maps: RwLock::default(),
        }
    }

    pub fn unit(&self) -> u64 {
        self.unit
    }

    pub fn device(&self) -> &Arc<dyn WritableBlockDevice> {
        &self.dev
    }

    fn read_maps(&self) -> RwLockReadGuard<'_, Maps> {
        self.maps.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_maps(&self) -> RwLockWriteGuard<'_, Maps> {
        self.maps.write().unwrap_or_else(|e| e.into_inner())
    }

    fn check(&self, offset: u64, len: usize) -> Result<u64> {
        offset
            .checked_add(len as u64)
            .filter(|&e| e <= self.size)
            .ok_or_else(|| {
                corrupt(format!(
                    "access of {len} bytes at {offset} outside the volume"
                ))
            })
    }

    /// Read through the overlay.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.check(offset, buf.len())?;
        self.dev.read_exact_at(offset, buf).map_err(io_err)?;
        let m = self.read_maps();
        overlay(&m.pending, self.unit, offset, buf);
        overlay(&m.txn, self.unit, offset, buf);
        Ok(())
    }

    /// Change metadata bytes (in the running operation's units).
    pub fn write_meta(&self, offset: u64, data: &[u8]) -> Result<()> {
        let end = self.check(offset, data.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let unit = self.unit;
        let mut m = self.write_maps();
        for u in offset / unit..=(end - 1) / unit {
            let u_start = u * unit;
            if u_start + unit > self.size {
                return Err(corrupt("metadata unit past the end of the volume"));
            }
            if !m.txn.contains_key(&u) {
                let base = match m.pending.get(&u) {
                    Some(p) => p.clone(),
                    None => {
                        let mut b = vec![0u8; unit as usize].into_boxed_slice();
                        self.dev.read_exact_at(u_start, &mut b).map_err(io_err)?;
                        b
                    }
                };
                m.txn.insert(u, base);
            }
            let block = m.txn.get_mut(&u).expect("inserted above");
            let from = offset.max(u_start);
            let to = end.min(u_start + unit);
            block[(from - u_start) as usize..(to - u_start) as usize]
                .copy_from_slice(&data[(from - offset) as usize..(to - offset) as usize]);
        }
        Ok(())
    }

    /// Write file data straight to the device.
    pub fn write_data(&self, offset: u64, data: &[u8]) -> Result<()> {
        let end = self.check(offset, data.len())?;
        if data.is_empty() {
            return Ok(());
        }
        {
            let m = self.read_maps();
            let range = offset / self.unit..=(end - 1) / self.unit;
            if m.pending.range(range.clone()).next().is_some()
                || m.txn.range(range).next().is_some()
            {
                return Err(corrupt(format!(
                    "file data write at {offset} overlaps volume metadata"
                )));
            }
        }
        self.dev.write_all_at(offset, data).map_err(io_err)
    }

    /// Write zeros to a data range.
    pub fn zero_data(&self, mut offset: u64, mut len: u64) -> Result<()> {
        const CHUNK: u64 = 1 << 20;
        let zeros = vec![0u8; CHUNK.min(len) as usize];
        while len > 0 {
            let n = CHUNK.min(len);
            self.write_data(offset, &zeros[..n as usize])?;
            offset += n;
            len -= n;
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<()> {
        self.dev.flush().map_err(Error::Io)
    }

    /// Drop the running operation's changes.
    pub fn abort_op(&self) {
        self.write_maps().txn.clear();
    }

    /// Keep the running operation's changes for the next commit.
    pub fn finish_op(&self) {
        let mut m = self.write_maps();
        let txn = std::mem::take(&mut m.txn);
        m.pending.extend(txn);
    }

    pub fn size_bytes(&self) -> u64 {
        self.size
    }

    /// Did the running operation change any metadata?
    pub fn txn_dirty_any(&self) -> bool {
        !self.read_maps().txn.is_empty()
    }

    /// Units of pending plus running-operation metadata.
    pub fn dirty_units(&self) -> u64 {
        let m = self.read_maps();
        let extra = m.txn.keys().filter(|k| !m.pending.contains_key(k)).count();
        (m.pending.len() + extra) as u64
    }

    /// Bytes of finished, uncommitted metadata.
    pub fn pending_bytes(&self) -> u64 {
        self.read_maps().pending.len() as u64 * self.unit
    }

    /// Bytes of pending plus running-operation metadata (both would go into
    /// one journal transaction).
    pub fn dirty_bytes(&self) -> u64 {
        self.dirty_units() * self.unit
    }

    /// Copy of the finished, uncommitted units: `(byte offset, data)`.
    pub fn pending_units(&self) -> Vec<(u64, Box<[u8]>)> {
        self.read_maps()
            .pending
            .iter()
            .map(|(&u, d)| (u * self.unit, d.clone()))
            .collect()
    }

    /// The pending units are now on the device.
    pub fn clear_pending(&self) {
        self.write_maps().pending.clear();
    }

    /// Drop all uncommitted metadata (after an unrecoverable error).
    pub fn discard_all(&self) {
        let mut m = self.write_maps();
        m.pending.clear();
        m.txn.clear();
    }

    /// Write `units` in place (no journal).
    pub fn write_in_place(&self, units: &[(u64, Box<[u8]>)]) -> Result<()> {
        for (off, data) in units {
            self.dev.write_all_at(*off, data).map_err(io_err)?;
        }
        Ok(())
    }
}

impl BlockDevice for Store {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.dev.read_exact_at(offset, buf)?;
        let m = self.read_maps();
        overlay(&m.pending, self.unit, offset, buf);
        overlay(&m.txn, self.unit, offset, buf);
        Ok(())
    }
}
