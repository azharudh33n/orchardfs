//! File name normalization, comparison and directory-record hashing.

use unicode_normalization::UnicodeNormalization;

const CRC32C_POLY: u32 = 0x82f6_3b78;

const fn crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ CRC32C_POLY
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = crc32c_table();

/// Raw CRC-32C register update (no initial or final inversion).
pub(crate) fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Canonical form used for both hashing and comparison: NFD, and for
/// case-insensitive volumes, Unicode default case folding (then NFD again so
/// the result is stable).
pub(crate) fn canonical(name: &str, case_fold: bool) -> String {
    let nfd: String = name.nfd().collect();
    if case_fold {
        caseless::default_case_fold_str(&nfd).nfd().collect()
    } else {
        nfd
    }
}

/// 22-bit directory-record name hash per the APFS reference: CRC-32C of the
/// UTF-32LE code points of the canonical name, complemented, low 22 bits.
///
/// The reference describes the input as a null-terminated UTF-32 string; it
/// is not explicit whether the terminator is hashed, so both variants are
/// available. `with_nul == false` is tried first.
pub(crate) fn name_hash(name: &str, case_fold: bool, with_nul: bool) -> u32 {
    // Standard CRC-32C is !update(!0, data); complementing it again leaves
    // the raw register value.
    let mut crc = !0u32;
    for ch in canonical(name, case_fold).chars() {
        crc = crc32c_update(crc, &u32::from(ch).to_le_bytes());
    }
    if with_nul {
        crc = crc32c_update(crc, &[0; 4]);
    }
    crc & 0x003f_ffff
}

/// `name_len_and_hash` as stored in `j_drec_hashed_key_t` for a UTF-8 name.
#[cfg(test)]
pub(crate) fn name_len_and_hash(name: &str, case_fold: bool) -> u32 {
    let len = (name.len() as u32 + 1) & 0x3ff;
    (name_hash(name, case_fold, false) << 10) | len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_standard_vector() {
        assert_eq!(!crc32c_update(!0, b"123456789"), 0xe306_9283);
        assert_eq!(!crc32c_update(!0, b""), 0);
    }

    #[test]
    fn canonical_forms() {
        let nfc = "caf\u{e9}";
        let nfd = "cafe\u{301}";
        assert_eq!(canonical(nfc, false), nfd);
        assert_eq!(canonical("CAF\u{c9}", true), canonical(nfd, true));
        assert_ne!(canonical("CAF\u{c9}", false), canonical(nfd, false));
        assert_eq!(canonical("Stra\u{df}e", true), canonical("STRASSE", true));
    }

    #[test]
    fn hash_is_normalization_and_case_insensitive() {
        let a = name_hash("Caf\u{e9}.txt", true, false);
        assert_eq!(a, name_hash("cafe\u{301}.TXT", true, false));
        assert_ne!(a, name_hash("Caf\u{e9}.txt", true, true));
        assert_eq!(
            name_hash("x", false, false),
            name_hash("x", false, false) & 0x3f_ffff
        );
        // Hand-checked: hash of the empty name is the low 22 bits of !0.
        assert_eq!(name_hash("", false, false), 0x3f_ffff);
        let packed = name_len_and_hash("abc", false);
        assert_eq!(packed & 0x3ff, 4);
        assert_eq!(packed >> 10, name_hash("abc", false, false));
    }
}
