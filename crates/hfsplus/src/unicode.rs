//! HFS+ name handling (TN1150 "HFS Plus Names", "Case-Insensitive String
//! Comparison Algorithm").
//!
//! * Names are stored as UTF-16, fully decomposed (Unicode 3.2 canonical
//!   decomposition, except U+2000-U+2FFF, U+F900-U+FAFF and U+2F800-U+2FAFF,
//!   as TN1150 specifies). Lookups from Windows may be NFC or NFD; both are
//!   decomposed the same way before comparing. The tables come from the
//!   `fs-mac-unicode` crate (Unicode 3.2 data and the TN1150 case-folding
//!   mapping, checked against names written by the macOS kernel).
//! * HFS+ and case-insensitive HFSX compare with `FastUnicodeCompare`: fold
//!   each unit with Apple's table, skip ignorable units (fold to 0), compare
//!   the folded sequences. Case-sensitive HFSX compares raw units.
//! * The BSD layer of macOS shows a catalog `/` as `:` (and the reverse),
//!   because `/` separates path components. We do the same so names match
//!   what macOS reports.

use std::cmp::Ordering;

use fs_mac_unicode::hfs_unicode::{case_fold, decompose_str};

/// Catalog form (UTF-16, decomposed, `:` stored as `/`) of a POSIX name.
pub fn to_catalog_name(name: &str) -> Vec<u16> {
    let mut units = decompose_str(name);
    for u in &mut units {
        if *u == u16::from(b':') {
            *u = u16::from(b'/');
        }
    }
    units
}

/// POSIX name for catalog units: `/` becomes `:`; unpaired surrogates
/// become U+FFFD.
pub fn from_catalog_name(units: &[u16]) -> String {
    let swapped: Vec<u16> = units
        .iter()
        .map(|&u| {
            if u == u16::from(b'/') {
                u16::from(b':')
            } else {
                u
            }
        })
        .collect();
    String::from_utf16_lossy(&swapped)
}

/// Order two catalog names as the volume does.
pub fn compare(
    a: impl IntoIterator<Item = u16>,
    b: impl IntoIterator<Item = u16>,
    case_sensitive: bool,
) -> Ordering {
    if case_sensitive {
        return a.into_iter().cmp(b);
    }
    let fold = |u: u16| match case_fold(u) {
        0 => None,
        f => Some(f),
    };
    a.into_iter()
        .filter_map(fold)
        .cmp(b.into_iter().filter_map(fold))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmp(a: &str, b: &str, cs: bool) -> Ordering {
        compare(to_catalog_name(a), to_catalog_name(b), cs)
    }

    #[test]
    fn nfc_and_nfd_inputs_give_the_same_catalog_name() {
        let nfd = to_catalog_name("Cafe\u{301}");
        assert_eq!(to_catalog_name("Caf\u{e9}"), nfd);
        assert_eq!(nfd, [0x43, 0x61, 0x66, 0x65, 0x301]);
        // Hangul syllable decomposes to conjoining jamo.
        assert_eq!(to_catalog_name("\u{AC00}"), [0x1100, 0x1161]);
        // TN1150 leaves U+2000-U+2FFF alone (e.g. OHM SIGN).
        assert_eq!(to_catalog_name("\u{2126}"), [0x2126]);
    }

    #[test]
    fn case_insensitive_compare_follows_fast_unicode_compare() {
        assert_eq!(cmp("README.txt", "readme.TXT", false), Ordering::Equal);
        assert_eq!(cmp("CAF\u{c9}", "caf\u{e9}", false), Ordering::Equal);
        assert_eq!(
            cmp("\u{391}\u{392}", "\u{3b1}\u{3b2}", false),
            Ordering::Equal
        );
        assert_eq!(cmp("a", "B", false), Ordering::Less);
        assert_eq!(cmp("ab", "a", false), Ordering::Greater);
        // Ignorable characters (ZWNJ, BOM) do not count.
        assert_eq!(cmp("a\u{200C}b", "ab", false), Ordering::Equal);
        assert_eq!(cmp("\u{FEFF}x", "X", false), Ordering::Equal);
        // NUL folds to 0xFFFF, so the private metadata folder sorts last.
        assert_eq!(
            cmp("\0\0\0\0HFS+ Private Data", "zzz", false),
            Ordering::Greater
        );
        // Precomposed vs decomposed inputs still match once decomposed.
        assert_eq!(cmp("\u{e9}", "e\u{301}", false), Ordering::Equal);
    }

    #[test]
    fn case_sensitive_compare_is_binary() {
        assert_eq!(cmp("README", "readme", true), Ordering::Less);
        assert_eq!(cmp("a\u{200C}b", "ab", true), Ordering::Greater);
        assert_eq!(cmp("\0x", "a", true), Ordering::Less);
        // Normalization still applies on HFSX.
        assert_eq!(cmp("\u{e9}", "e\u{301}", true), Ordering::Equal);
    }

    #[test]
    fn colon_and_slash_swap() {
        assert_eq!(to_catalog_name("a:b"), [0x61, 0x2F, 0x62]);
        assert_eq!(from_catalog_name(&[0x61, 0x2F, 0x62]), "a:b");
        assert_eq!(from_catalog_name(&[0xD800]), "\u{FFFD}");
    }
}
