//! Cryptographic building blocks for software-encrypted APFS volumes.
//!
//! - AES-XTS-128 on 512-byte data units ([`XtsKey`]): keybags, encrypted
//!   metadata blocks and file data.
//! - RFC 3394 AES key unwrap ([`unwrap_key`]): KEK and VEK.
//! - PBKDF2-HMAC-SHA256 ([`derive_password_key`]): user password to the key
//!   that unwraps a KEK.
//! - A small DER-style TLV reader ([`Tlv`]) for the KEK and VEK blobs.
//!
//! Key material is held in [`Zeroizing`] buffers or in AES key schedules
//! that zeroize on drop (the `aes` crate's `zeroize` feature).

use aes::cipher::{Array, KeyInit};
use aes::Aes128;
use aes_kw::{KwAes128, KwAes256};
use orchardfs_vfs::Result;
use sha2::Sha256;
use xts_mode::Xts128;
use zeroize::Zeroizing;

use crate::bytes::corrupt;

/// Size of an AES-XTS data unit in APFS.
pub(crate) const XTS_UNIT: usize = 512;

/// Highest PBKDF2 iteration count we run for one unlock record. macOS
/// calibrates the count to the Mac that made the volume: real keybags use a
/// few hundred thousand to a few million (the test fixture: 564,174). A
/// larger value is treated as hostile input (CPU exhaustion).
pub(crate) const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;
/// Highest total PBKDF2 iteration count of one unlock attempt, summed over
/// every unlock record of the volume. Checked before any PBKDF2 work, so a
/// hostile keybag cannot make one `Unlock` take more than a few seconds.
pub(crate) const MAX_PBKDF2_ITERATIONS_PER_UNLOCK: u64 = 20_000_000;

/// An AES-XTS-128 key: two AES-128 keys (key 1 encrypts data, key 2 the tweak).
pub(crate) struct XtsKey(Xts128<Aes128>);

impl XtsKey {
    /// From 32 bytes: key 1 then key 2.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut k1 = Array::<u8, aes::cipher::consts::U16>::default();
        let mut k2 = Array::<u8, aes::cipher::consts::U16>::default();
        k1.copy_from_slice(&key[..16]);
        k2.copy_from_slice(&key[16..]);
        let xts = Xts128::new(Aes128::new(&k1), Aes128::new(&k2));
        zeroize::Zeroize::zeroize(&mut k1[..]);
        zeroize::Zeroize::zeroize(&mut k2[..]);
        Self(xts)
    }

    /// Key used for keybags: the 16-byte UUID as both halves.
    pub fn from_uuid(uuid: &[u8; 16]) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        key[..16].copy_from_slice(uuid);
        key[16..].copy_from_slice(uuid);
        Self::new(&key)
    }

    /// Decrypt `buf` in place. `buf` must be a whole number of 512-byte units;
    /// the first unit uses tweak `first_unit`, the next `first_unit + 1`, ...
    pub fn decrypt(&self, buf: &mut [u8], first_unit: u128) -> Result<()> {
        if !buf.len().is_multiple_of(XTS_UNIT) {
            return Err(corrupt(format!(
                "encrypted range of {} bytes is not a multiple of {XTS_UNIT}",
                buf.len()
            )));
        }
        self.decrypt_units(buf, XTS_UNIT, first_unit);
        Ok(())
    }

    fn decrypt_units(&self, buf: &mut [u8], unit: usize, first_unit: u128) {
        self.0
            .decrypt_area(buf, unit, first_unit, xts_mode::get_tweak_default);
    }

    #[cfg(test)]
    fn encrypt_units(&self, buf: &mut [u8], unit: usize, first_unit: u128) {
        self.0
            .encrypt_area(buf, unit, first_unit, xts_mode::get_tweak_default);
    }
}

/// Number of the first 512-byte unit of physical block `paddr`.
pub(crate) fn block_unit(paddr: u64, block_size: u64) -> u128 {
    u128::from(paddr) * u128::from(block_size / XTS_UNIT as u64)
}

/// RFC 3394 AES key unwrap with a 128- or 256-bit key-encryption key.
/// Returns `None` when the integrity check fails (wrong key) or the sizes
/// are invalid.
pub(crate) fn unwrap_key(kek: &[u8], wrapped: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let mut out = Zeroizing::new(vec![0u8; wrapped.len() - 8]);
    let ok = match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .is_ok(),
        32 => KwAes256::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .is_ok(),
        _ => false,
    };
    ok.then_some(out)
}

/// PBKDF2-HMAC-SHA256 of `password` into a 32-byte key.
pub(crate) fn derive_password_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out[..]);
    out
}

/// A run of DER-style tag/length/value items (single-byte tags, definite
/// lengths up to 0xffff). Used for the KEK and VEK blobs in keybags.
pub(crate) struct Tlv<'a>(Vec<(u8, &'a [u8])>);

impl<'a> Tlv<'a> {
    /// Parse `b` as a sequence of items that exactly fills it.
    pub fn parse(mut b: &'a [u8]) -> Result<Self> {
        let bad = || corrupt("malformed key blob");
        let mut items = Vec::new();
        while !b.is_empty() {
            if items.len() >= 64 {
                return Err(bad());
            }
            let tag = b[0];
            let first = *b.get(1).ok_or_else(bad)?;
            let (len, hdr) = match first {
                0..=0x7f => (usize::from(first), 2),
                0x81 => (usize::from(*b.get(2).ok_or_else(bad)?), 3),
                0x82 => {
                    let hi = usize::from(*b.get(2).ok_or_else(bad)?);
                    let lo = usize::from(*b.get(3).ok_or_else(bad)?);
                    ((hi << 8) | lo, 4)
                }
                _ => return Err(bad()),
            };
            let value = b.get(hdr..hdr + len).ok_or_else(bad)?;
            items.push((tag, value));
            b = &b[hdr + len..];
        }
        Ok(Self(items))
    }

    /// Value of the first item with `tag`.
    pub fn get(&self, tag: u8) -> Result<&'a [u8]> {
        self.0
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| *v)
            .ok_or_else(|| corrupt(format!("key blob lacks field {tag:#04x}")))
    }

    /// The single item of a run that must hold exactly one item with `tag`
    /// (the outer `SEQUENCE` of a blob).
    pub fn only(&self, tag: u8) -> Result<&'a [u8]> {
        match self.0.as_slice() {
            [(t, v)] if *t == tag => Ok(v),
            _ => Err(corrupt("key blob is not a single sequence")),
        }
    }

    /// Big-endian unsigned integer of at most 8 bytes.
    pub fn uint(&self, tag: u8) -> Result<u64> {
        let v = self.get(tag)?;
        if v.is_empty() || v.len() > 9 || (v.len() == 9 && v[0] != 0) {
            return Err(corrupt(format!("key blob integer {tag:#04x} is invalid")));
        }
        Ok(v.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc3394_unwrap_vectors() {
        // RFC 3394 section 4.1: 128-bit key data with a 128-bit KEK.
        let kek = h("000102030405060708090A0B0C0D0E0F");
        let wrapped = h("1FA68B0A8112B447 AEF34BD8FB5A7B82 9D3E862371D2CFE5");
        let key = unwrap_key(&kek, &wrapped).unwrap();
        assert_eq!(&key[..], &h("00112233445566778899AABBCCDDEEFF")[..]);
        // RFC 3394 section 4.6: 256-bit key data with a 256-bit KEK.
        let kek = h("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let wrapped = h("28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326
             CBC7F0E71A99F43B FB988B9B7A02DD21");
        let key = unwrap_key(&kek, &wrapped).unwrap();
        assert_eq!(
            &key[..],
            &h("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")[..]
        );
        // A wrong KEK fails the integrity check instead of returning garbage.
        let mut bad = kek.clone();
        bad[0] ^= 1;
        assert!(unwrap_key(&bad, &wrapped).is_none());
        // Bad sizes are rejected, not panicked on.
        assert!(unwrap_key(&kek, &wrapped[..20]).is_none());
        assert!(unwrap_key(&kek, &wrapped[..16]).is_none());
        assert!(unwrap_key(&kek[..20], &wrapped).is_none());
    }

    #[test]
    fn pbkdf2_sha256_vectors() {
        // Widely published PBKDF2-HMAC-SHA256 vectors (P="password", S="salt").
        let k = derive_password_key(b"password", b"salt", 1);
        assert_eq!(
            &k[..],
            &h("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")[..]
        );
        let k = derive_password_key(b"password", b"salt", 2);
        assert_eq!(
            &k[..],
            &h("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")[..]
        );
        let k = derive_password_key(b"password", b"salt", 4096);
        assert_eq!(
            &k[..],
            &h("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")[..]
        );
    }

    #[test]
    fn xts_aes128_ieee1619_vectors() {
        // IEEE P1619 / D16 XTS-AES-128 vector 1: all-zero keys, unit 0.
        let key = XtsKey::new(&[0u8; 32]);
        let mut buf = h("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e");
        key.decrypt_units(&mut buf, 32, 0);
        assert_eq!(buf, vec![0u8; 32]);

        // Vector 2: key1 = 11.., key2 = 22.., data unit 0x3333333333.
        let mut k = [0x11u8; 32];
        k[16..].fill(0x22);
        let key = XtsKey::new(&k);
        let mut buf = h("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0");
        key.decrypt_units(&mut buf, 32, 0x33_3333_3333);
        assert_eq!(buf, vec![0x44u8; 32]);

        // Vector 4: a whole 512-byte unit (first 32 ciphertext bytes checked),
        // and decrypt() inverts it.
        let k: [u8; 32] = h("2718281828459045235360287471352631415926535897932384626433832795")
            .try_into()
            .unwrap();
        let key = XtsKey::new(&k);
        let plain: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
        let mut buf = plain.clone();
        key.encrypt_units(&mut buf, XTS_UNIT, 0);
        assert_eq!(
            &buf[..32],
            &h("27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c")[..]
        );
        key.decrypt(&mut buf, 0).unwrap();
        assert_eq!(buf, plain);
        assert!(key.decrypt(&mut [0u8; 100], 0).is_err());
    }

    #[test]
    fn tlv_parsing_is_bounds_checked() {
        let blob = h("30 0b 80 01 00 81 02 aa bb 84 02 01 00");
        let outer = Tlv::parse(&blob).unwrap();
        let inner = Tlv::parse(outer.only(0x30).unwrap()).unwrap();
        assert_eq!(inner.get(0x81).unwrap(), &[0xaa, 0xbb]);
        assert_eq!(inner.uint(0x84).unwrap(), 256);
        assert!(inner.get(0x85).is_err());
        // Truncated values, unsupported length forms, empty integers.
        assert!(Tlv::parse(&h("30 0c 80 01 00")).is_err());
        assert!(Tlv::parse(&h("30 83 00 00 01 00")).is_err());
        assert!(Tlv::parse(&h("30")).is_err());
        assert!(Tlv::parse(&h("84 00")).unwrap().uint(0x84).is_err());
        assert!(Tlv::parse(&h("84 09 01 00 00 00 00 00 00 00 00"))
            .unwrap()
            .uint(0x84)
            .is_err());
    }
}
