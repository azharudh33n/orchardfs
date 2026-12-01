//! Keybags and the password unlock chain of software-encrypted volumes.
//!
//! Chain (Apple File System Reference, "Accessing Encrypted Objects"):
//! container keybag (decrypted with the container UUID) -> the volume's
//! wrapped VEK and the location of the volume keybag (decrypted with the
//! volume UUID) -> password unlock records holding wrapped KEKs.
//! A KEK is unwrapped with PBKDF2-HMAC-SHA256(password), the VEK with the KEK.

use std::fmt;

use orchardfs_vfs::{Error, Result};

use crate::bytes::{corrupt, slice, u16_at, u32_at, u64_at, uuid_at};
use crate::crypto::{
    block_unit, derive_password_key, unwrap_key, Tlv, XtsKey, MAX_PBKDF2_ITERATIONS,
    MAX_PBKDF2_ITERATIONS_PER_UNLOCK,
};
use crate::object::{checksum_ok, ObjHeader, Store};

const KB_TAG_VOLUME_KEY: u16 = 2;
const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
const KB_TAG_VOLUME_PASSPHRASE_HINT: u16 = 4;

/// `OBJECT_TYPE_CONTAINER_KEYBAG` ('keys') and `OBJECT_TYPE_VOLUME_KEYBAG`
/// ('recs'): four-character codes that fill the whole 32-bit type field.
const OBJECT_TYPE_CONTAINER_KEYBAG: u32 = u32::from_be_bytes(*b"keys");
const OBJECT_TYPE_VOLUME_KEYBAG: u32 = u32::from_be_bytes(*b"recs");

const APFS_KEYBAG_VERSION: u16 = 2;
/// `APFS_VOL_KEYBAG_ENTRY_MAX_SIZE`.
const KEYBAG_ENTRY_MAX: usize = 512;
/// Largest keybag we read. Real ones fill a single block.
const MAX_KEYBAG_BLOCKS: u64 = 16;
/// Most password unlock records a volume may have. Each costs one PBKDF2
/// run, so a hostile keybag must not be able to demand many; real volumes
/// have one per user plus a recovery key. The total work is also capped by
/// [`MAX_PBKDF2_ITERATIONS_PER_UNLOCK`].
const MAX_UNLOCK_RECORDS: usize = 8;
// Real volumes fit the budget: every allowed record at the fixture's count
// (564,174), or one record at the per-record maximum.
const _: () = assert!(
    MAX_UNLOCK_RECORDS as u64 * 564_174 <= MAX_PBKDF2_ITERATIONS_PER_UNLOCK
        && MAX_PBKDF2_ITERATIONS <= MAX_PBKDF2_ITERATIONS_PER_UNLOCK
);
/// `kb_locker_t` header (version, nkeys, nbytes, padding) after `obj_phys_t`.
const LOCKER_ENTRIES: usize = 48;
/// `keybag_entry_t` header: uuid, tag, keylen, padding.
const ENTRY_HEADER: usize = 24;

/// Error payload that marks a password that unlocks no record of the volume.
/// Test for it with [`crate::is_wrong_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongPassword;

impl fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("wrong password")
    }
}

impl std::error::Error for WrongPassword {}

pub(crate) fn wrong_password() -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        WrongPassword,
    ))
}

/// One `keybag_entry_t`.
struct Entry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

/// A decrypted, parsed keybag (`kb_locker_t`).
struct Keybag(Vec<Entry>);

impl Keybag {
    /// Read `count` blocks at `start`, decrypt them with `uuid` and parse.
    fn read(store: &Store, start: u64, count: u64, uuid: &[u8; 16], obj_type: u32) -> Result<Self> {
        if start == 0 || count == 0 || count > MAX_KEYBAG_BLOCKS {
            return Err(corrupt(format!(
                "keybag location {start:#x}+{count} is invalid"
            )));
        }
        let mut buf = store.read_blocks(start, count)?;
        XtsKey::from_uuid(uuid).decrypt(&mut buf, block_unit(start, store.bs()))?;
        if !checksum_ok(&buf) {
            return Err(corrupt(format!(
                "keybag at block {start:#x} does not decrypt to a valid object"
            )));
        }
        let h = ObjHeader::parse(&buf)?;
        if h.type_and_flags != obj_type {
            return Err(corrupt(format!(
                "keybag at block {start:#x} has type {:#x}",
                h.type_and_flags
            )));
        }
        Self::parse(&buf)
    }

    fn parse(buf: &[u8]) -> Result<Self> {
        let version = u16_at(buf, 32)?;
        if version != APFS_KEYBAG_VERSION {
            return Err(Error::Unsupported(format!("keybag version {version}")));
        }
        let nkeys = u16_at(buf, 34)?;
        let nbytes = u32_at(buf, 36)? as usize;
        let area = slice(buf, LOCKER_ENTRIES, nbytes)?;
        let mut entries = Vec::with_capacity(usize::from(nkeys));
        let mut off = 0usize;
        for _ in 0..nkeys {
            let keylen = usize::from(u16_at(area, off + 18)?);
            if keylen > KEYBAG_ENTRY_MAX {
                return Err(corrupt(format!("keybag entry of {keylen} bytes")));
            }
            entries.push(Entry {
                uuid: uuid_at(area, off)?,
                tag: u16_at(area, off + 16)?,
                data: slice(area, off + ENTRY_HEADER, keylen)?.to_vec(),
            });
            // Entries are 16-byte aligned.
            off = (off + ENTRY_HEADER + keylen).next_multiple_of(16);
        }
        Ok(Self(entries))
    }

    fn find(&self, uuid: &[u8; 16], tag: u16) -> Option<&Entry> {
        self.0.iter().find(|e| &e.uuid == uuid && e.tag == tag)
    }
}

/// Where the container keybag lives and how to decrypt it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Locker {
    /// `nx_keylocker` (start block, block count).
    pub start: u64,
    pub count: u64,
    pub container_uuid: [u8; 16],
}

/// The keybags that concern one volume.
struct VolumeKeybags {
    /// Wrapped VEK blob from the container keybag.
    vek_blob: Vec<u8>,
    volume: Keybag,
}

fn volume_keybags(store: &Store, locker: &Locker, volume_uuid: &[u8; 16]) -> Result<VolumeKeybags> {
    if locker.start == 0 {
        return Err(Error::Unsupported(
            "encrypted volume without a container keybag (hardware encryption)".into(),
        ));
    }
    let container = Keybag::read(
        store,
        locker.start,
        locker.count,
        &locker.container_uuid,
        OBJECT_TYPE_CONTAINER_KEYBAG,
    )?;
    let vek = container
        .find(volume_uuid, KB_TAG_VOLUME_KEY)
        .ok_or_else(|| corrupt("container keybag has no key for this volume"))?;
    let loc = container
        .find(volume_uuid, KB_TAG_VOLUME_UNLOCK_RECORDS)
        .ok_or_else(|| corrupt("container keybag does not locate the volume keybag"))?;
    let volume = Keybag::read(
        store,
        u64_at(&loc.data, 0)?,
        u64_at(&loc.data, 8)?,
        volume_uuid,
        OBJECT_TYPE_VOLUME_KEYBAG,
    )?;
    Ok(VolumeKeybags {
        vek_blob: vek.data.clone(),
        volume,
    })
}

/// The `0xa3` key-wrapping structure inside a KEK or VEK blob:
/// `SEQUENCE { [0] version, [1] hmac, [2] salt, [3] { [0] version, [1] uuid,
/// [2] flags, [3] wrapped key, [4] iterations, [5] salt } }`.
fn blob_body(blob: &[u8]) -> Result<Tlv<'_>> {
    let outer = Tlv::parse(blob)?;
    let fields = Tlv::parse(outer.only(0x30)?)?;
    Tlv::parse(fields.get(0xa3)?)
}

/// The parts of a password unlock record (a wrapped KEK) that PBKDF2 needs.
struct KekRecord<'a> {
    wrapped: &'a [u8],
    salt: &'a [u8],
    iterations: u64,
}

impl<'a> KekRecord<'a> {
    /// Parse and bound-check one unlock record. No PBKDF2 work.
    fn parse(record: &'a [u8]) -> Result<Self> {
        let body = blob_body(record)?;
        let wrapped = body.get(0x83)?;
        let salt = body.get(0x85)?;
        let iterations = body.uint(0x84)?;
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(corrupt(format!(
                "unlock record asks for {iterations} PBKDF2 iterations"
            )));
        }
        if salt.is_empty() || salt.len() > 64 || wrapped.len() != 40 {
            return Err(Error::Unsupported(format!(
                "unlock record with a {}-byte salt and a {}-byte wrapped key",
                salt.len(),
                wrapped.len()
            )));
        }
        Ok(Self {
            wrapped,
            salt,
            iterations,
        })
    }

    /// Run PBKDF2 and try to unwrap the KEK with `password`.
    /// `None` means the password does not open this record.
    fn unwrap(&self, password: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let derived = derive_password_key(password.as_bytes(), self.salt, self.iterations as u32);
        unwrap_key(&derived[..], self.wrapped)
    }
}

/// Try to unwrap the KEK of one unlock record with `password`.
/// `Ok(None)` means the password does not open this record.
#[cfg(test)]
fn unwrap_kek(record: &[u8], password: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    Ok(KekRecord::parse(record)?.unwrap(password))
}

/// Try `password` on the volume's unlock records and return the first KEK
/// it unwraps. The number of records and the PBKDF2 iterations they ask
/// for in total are checked before any key derivation runs.
fn unlock_records(records: &[&[u8]], password: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if records.len() > MAX_UNLOCK_RECORDS {
        return Err(Error::Unsupported(format!(
            "volume with {} password unlock records (at most {MAX_UNLOCK_RECORDS} are supported)",
            records.len()
        )));
    }
    let parsed: Vec<Result<KekRecord<'_>>> = records.iter().map(|r| KekRecord::parse(r)).collect();
    let total: u64 = parsed.iter().flatten().map(|r| r.iterations).sum();
    if total > MAX_PBKDF2_ITERATIONS_PER_UNLOCK {
        return Err(Error::Unsupported(format!(
            "the volume's unlock records ask for {total} PBKDF2 iterations in total \
             (at most {MAX_PBKDF2_ITERATIONS_PER_UNLOCK} are supported)"
        )));
    }
    let mut tried = false;
    let mut last_err = None;
    for rec in parsed {
        match rec {
            Ok(rec) => match rec.unwrap(password) {
                Some(kek) => return Ok(kek),
                None => tried = true,
            },
            Err(e) => last_err = Some(e),
        }
    }
    match (tried, last_err) {
        (true, _) => Err(wrong_password()),
        (false, Some(e)) => Err(e),
        (false, None) => Err(corrupt("volume keybag has no password unlock records")),
    }
}

/// Unwrap the VEK of a volume with `password` and return its XTS key.
/// A password that opens no unlock record yields [`wrong_password`].
pub(crate) fn unlock(
    store: &Store,
    locker: &Locker,
    volume_uuid: &[u8; 16],
    password: &str,
) -> Result<XtsKey> {
    let bags = volume_keybags(store, locker, volume_uuid)?;
    let vek_body = blob_body(&bags.vek_blob)?;
    let wrapped_vek = vek_body.get(0x83)?;
    if wrapped_vek.len() != 40 {
        return Err(Error::Unsupported(format!(
            "{}-byte wrapped volume key (only 256-bit AES-XTS keys are supported)",
            wrapped_vek.len()
        )));
    }

    let records: Vec<&[u8]> = bags
        .volume
        .0
        .iter()
        .filter(|e| e.tag == KB_TAG_VOLUME_UNLOCK_RECORDS)
        .map(|e| e.data.as_slice())
        .collect();
    let kek = unlock_records(&records, password)?;
    let vek = unwrap_key(&kek[..], wrapped_vek)
        .ok_or_else(|| corrupt("the unlocked key-encryption key does not unwrap the volume key"))?;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&vek[..]);
    Ok(XtsKey::new(&key))
}

/// The password hint stored in the volume keybag, if any.
pub(crate) fn password_hint(
    store: &Store,
    locker: &Locker,
    volume_uuid: &[u8; 16],
) -> Result<Option<String>> {
    let bags = volume_keybags(store, locker, volume_uuid)?;
    Ok(bags
        .volume
        .0
        .iter()
        .find(|e| e.tag == KB_TAG_VOLUME_PASSPHRASE_HINT)
        .map(|e| crate::bytes::c_string(&e.data))
        .filter(|h| !h.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locker(entries: &[([u8; 16], u16, &[u8])]) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        let mut off = LOCKER_ENTRIES;
        for (uuid, tag, data) in entries {
            b[off..off + 16].copy_from_slice(uuid);
            b[off + 16..off + 18].copy_from_slice(&tag.to_le_bytes());
            b[off + 18..off + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
            b[off + 24..off + 24 + data.len()].copy_from_slice(data);
            off = (off + 24 + data.len()).next_multiple_of(16);
        }
        b[32..34].copy_from_slice(&2u16.to_le_bytes());
        b[34..36].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        b[36..40].copy_from_slice(&((off - LOCKER_ENTRIES) as u32).to_le_bytes());
        b
    }

    #[test]
    fn parses_aligned_entries() {
        let b = locker(&[([1; 16], 3, &[9; 16]), ([2; 16], 4, b"hint\0")]);
        let kb = Keybag::parse(&b).unwrap();
        assert_eq!(kb.find(&[1; 16], 3).unwrap().data, vec![9; 16]);
        assert_eq!(kb.find(&[2; 16], 4).unwrap().data, b"hint\0");
        assert!(kb.find(&[1; 16], 4).is_none());
    }

    #[test]
    fn rejects_hostile_lockers() {
        // Version 1.
        let mut b = locker(&[([1; 16], 3, &[9; 16])]);
        b[32] = 1;
        assert!(matches!(Keybag::parse(&b), Err(Error::Unsupported(_))));
        // nbytes past the block.
        let mut b = locker(&[([1; 16], 3, &[9; 16])]);
        b[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Keybag::parse(&b).is_err());
        // More keys than the entry area holds.
        let mut b = locker(&[([1; 16], 3, &[9; 16])]);
        b[34..36].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(Keybag::parse(&b).is_err());
        // An entry longer than the maximum.
        let mut b = locker(&[([1; 16], 3, &[9; 16])]);
        b[LOCKER_ENTRIES + 18..LOCKER_ENTRIES + 20].copy_from_slice(&600u16.to_le_bytes());
        assert!(Keybag::parse(&b).is_err());
    }

    /// An unlock record shaped like the ones macOS writes.
    fn record(iterations: &[u8], wrapped_len: usize) -> Vec<u8> {
        let mut inner = vec![0x80, 1, 0, 0x81, 16];
        inner.extend([7u8; 16]);
        inner.extend([0x82, 8, 0, 0, 0, 0, 2, 0, 0, 0, 0x83, wrapped_len as u8]);
        inner.extend(vec![0xa6; wrapped_len]);
        inner.extend([0x84, iterations.len() as u8]);
        inner.extend(iterations);
        inner.extend([0x85, 16]);
        inner.extend([5u8; 16]);
        let mut seq = vec![0x80, 1, 0, 0x81, 32];
        seq.extend([0u8; 32]);
        seq.extend([0x82, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0xa3, inner.len() as u8]);
        seq.extend(inner);
        let mut out = vec![0x30, 0x81, seq.len() as u8];
        out.extend(seq);
        out
    }

    #[test]
    fn unlock_record_bounds() {
        // Absurd iteration counts are refused before any PBKDF2 work.
        let r = record(&[0x01, 0x00, 0x00, 0x00, 0x00], 40);
        assert!(matches!(unwrap_kek(&r, "x"), Err(Error::Corrupt(_))));
        let r = record(&[0x00], 40);
        assert!(unwrap_kek(&r, "x").is_err());
        // Wrong wrapped-key size.
        let r = record(&[0x01], 24);
        assert!(matches!(unwrap_kek(&r, "x"), Err(Error::Unsupported(_))));
        // A valid record with a password that does not match.
        let r = record(&[0x01], 40);
        assert!(matches!(unwrap_kek(&r, "x"), Ok(None)));
        // Truncated blob.
        assert!(unwrap_kek(&r[..r.len() - 3], "x").is_err());
    }

    /// Minimal big-endian encoding of `n` for the iterations field.
    fn be_uint(n: u64) -> Vec<u8> {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count().min(7);
        b[skip..].to_vec()
    }

    /// Time-boxed: every refusal below happens before any PBKDF2 work (a
    /// single 10-million-iteration run takes many seconds in a debug build).
    fn refused_quickly(records: &[&[u8]], what: &str) {
        let t = std::time::Instant::now();
        match unlock_records(records, "x") {
            Err(Error::Unsupported(m)) => assert!(m.contains(what), "{m}"),
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("unlocked"),
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn pbkdf2_work_per_unlock_is_capped() {
        // Three records at the per-record maximum: 30 million in total.
        let big = record(&be_uint(MAX_PBKDF2_ITERATIONS), 40);
        refused_quickly(&[big.as_slice(); 3], "30000000 PBKDF2 iterations in total");
        // Absurd totals made of many mid-sized records.
        let mid = record(&be_uint(3_000_000), 40);
        refused_quickly(&[mid.as_slice(); 8], "24000000 PBKDF2 iterations in total");
        // More records than supported.
        let small = record(&[0x01], 40);
        refused_quickly(
            &[small.as_slice(); MAX_UNLOCK_RECORDS + 1],
            "9 password unlock records",
        );

        // Corrupt records do not count; cheap ones that fit still run and
        // report a wrong password.
        let bad = record(&[0x01, 0x00, 0x00, 0x00, 0x00], 40);
        let mut recs: Vec<&[u8]> = vec![&bad; 3];
        recs.extend([&small[..]; 5]);
        assert!(crate::is_wrong_password(
            &unlock_records(&recs, "x").err().unwrap()
        ));
    }

    #[test]
    fn wrong_password_is_recognisable() {
        assert!(crate::is_wrong_password(&wrong_password()));
        assert!(!crate::is_wrong_password(&corrupt("x")));
        assert!(!crate::is_wrong_password(&Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied"
        ))));
    }
}
