//! In-memory disks and the write recorder used by the crash simulator.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use orchardfs_vfs::{BlockDevice, WritableBlockDevice};

const PAGE: usize = 4096;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn check(offset: u64, len: usize, size: u64) -> io::Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= size => Ok(()),
        _ => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

/// Copy-on-write disk: a shared base image plus changed 4 KiB pages.
/// Many test cases share one base without copying it.
pub struct MemDisk {
    base: Arc<Vec<u8>>,
    pages: RwLock<HashMap<u64, Box<[u8]>>>,
}

impl MemDisk {
    pub fn new(base: Arc<Vec<u8>>) -> Self {
        Self {
            base,
            pages: RwLock::new(HashMap::new()),
        }
    }

    /// Independent copy of the current contents.
    pub fn fork(&self) -> Self {
        Self {
            base: self.base.clone(),
            pages: RwLock::new(self.pages.read().unwrap().clone()),
        }
    }

    /// The whole disk as one buffer.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = self.base.as_ref().clone();
        for (&p, page) in self.pages.read().unwrap().iter() {
            let start = p as usize * PAGE;
            let end = (start + PAGE).min(out.len());
            out[start..end].copy_from_slice(&page[..end - start]);
        }
        out
    }

    fn page_range(&self, p: u64) -> (usize, usize) {
        let start = p as usize * PAGE;
        (start, (start + PAGE).min(self.base.len()))
    }
}

impl BlockDevice for MemDisk {
    fn size(&self) -> u64 {
        self.base.len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check(offset, buf.len(), self.size())?;
        let pages = self.pages.read().unwrap();
        let mut done = 0;
        while done < buf.len() {
            let pos = offset as usize + done;
            let p = (pos / PAGE) as u64;
            let in_page = pos % PAGE;
            let n = (PAGE - in_page).min(buf.len() - done);
            match pages.get(&p) {
                Some(page) => buf[done..done + n].copy_from_slice(&page[in_page..in_page + n]),
                None => buf[done..done + n].copy_from_slice(&self.base[pos..pos + n]),
            }
            done += n;
        }
        Ok(())
    }
}

impl WritableBlockDevice for MemDisk {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check(offset, buf.len(), self.size())?;
        let mut pages = self.pages.write().unwrap();
        let mut done = 0;
        while done < buf.len() {
            let pos = offset as usize + done;
            let p = (pos / PAGE) as u64;
            let in_page = pos % PAGE;
            let n = (PAGE - in_page).min(buf.len() - done);
            let page = pages.entry(p).or_insert_with(|| {
                let (s, e) = self.page_range(p);
                let mut v = vec![0u8; PAGE];
                v[..e - s].copy_from_slice(&self.base[s..e]);
                v.into_boxed_slice()
            });
            page[in_page..in_page + n].copy_from_slice(&buf[done..done + n]);
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Points in the operation sequence, logged between device events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Operation `i` (index in the concrete trace) was sent.
    OpStart(usize),
    /// Operation `i` returned.
    OpEnd(usize),
    /// Operation `i` (`sync`, `unmount`) returned `Ok`: everything before it
    /// must survive a crash.
    Durable(usize),
}

#[derive(Debug, Clone)]
pub enum Event {
    Write { offset: u64, data: Arc<[u8]> },
    Flush,
    Mark(Mark),
}

/// Passes every call to `inner` and logs writes and flushes in order.
pub struct RecordingDevice {
    inner: Arc<dyn WritableBlockDevice>,
    log: Mutex<Vec<Event>>,
}

impl RecordingDevice {
    pub fn new(inner: Arc<dyn WritableBlockDevice>) -> Self {
        Self {
            inner,
            log: Mutex::new(Vec::new()),
        }
    }

    pub fn mark(&self, m: Mark) {
        lock(&self.log).push(Event::Mark(m));
    }

    pub fn events(&self) -> Vec<Event> {
        lock(&self.log).clone()
    }
}

impl BlockDevice for RecordingDevice {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_exact_at(offset, buf)
    }
}

impl WritableBlockDevice for RecordingDevice {
    fn write_all_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        // Log under the lock so the order matches the order of effects.
        let mut log = lock(&self.log);
        self.inner.write_all_at(offset, buf)?;
        log.push(Event::Write {
            offset,
            data: Arc::from(buf),
        });
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        let mut log = lock(&self.log);
        self.inner.flush()?;
        log.push(Event::Flush);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_disk_copy_on_write() {
        let base = Arc::new((0..10_000u32).map(|i| i as u8).collect::<Vec<_>>());
        let a = MemDisk::new(base.clone());
        a.write_all_at(4090, &[0xAA; 12]).unwrap();
        let b = a.fork();
        b.write_all_at(0, &[1, 2]).unwrap();
        let mut buf = [0u8; 16];
        a.read_exact_at(4088, &mut buf).unwrap();
        assert_eq!(&buf[..2], &[base[4088], base[4089]]);
        assert_eq!(&buf[2..14], &[0xAA; 12]);
        assert_eq!(&buf[14..], &[base[4102], base[4103]]);
        assert_eq!(a.to_vec()[0], 0);
        assert_eq!(b.to_vec()[..2], [1, 2]);
        assert!(a.write_all_at(9_999, &[0, 0]).is_err());
        // Last, partial page.
        a.write_all_at(9_998, &[7, 7]).unwrap();
        assert_eq!(a.to_vec()[9_998..], [7, 7]);
    }
}
