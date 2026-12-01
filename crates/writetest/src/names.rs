//! Volume name rules, as TN1150 defines them.
//!
//! * Every name is stored decomposed (Unicode 3.2 canonical decomposition with
//!   TN1150's exclusions). NFC and NFD spellings of a name are the same name
//!   on HFS+ *and* on HFSX.
//! * HFS+ (and case-insensitive HFSX) compare with Apple's
//!   `FastUnicodeCompare` fold; ignorable code points do not count.
//! * Case-sensitive HFSX compares the decomposed UTF-16 units.
//! * The catalog stores `:` as `/`; the POSIX view shows `:`.
//!
//! The tables come from `fs-mac-unicode`, the crate the reader uses. They
//! were checked against names the macOS kernel writes.

use fs_mac_unicode::hfs_unicode::{case_fold, decompose_str};
use serde::{Deserialize, Serialize};

/// Longest name in UTF-16 units, after decomposition.
pub const MAX_NAME_UNITS: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NameRules {
    /// HFS+ and case-insensitive HFSX.
    CaseInsensitive,
    /// Case-sensitive HFSX: binary compare of decomposed names.
    CaseSensitive,
}

impl NameRules {
    pub fn from_case_sensitive(cs: bool) -> Self {
        if cs {
            Self::CaseSensitive
        } else {
            Self::CaseInsensitive
        }
    }

    pub fn case_sensitive(self) -> bool {
        self == Self::CaseSensitive
    }

    /// Ordering and identity key of `name` in a directory.
    pub fn key(self, name: &str) -> Vec<u16> {
        let units = catalog_units(name);
        match self {
            Self::CaseSensitive => units,
            Self::CaseInsensitive => units
                .into_iter()
                .map(case_fold)
                .filter(|&u| u != 0)
                .collect(),
        }
    }

    pub fn same(self, a: &str, b: &str) -> bool {
        self.key(a) == self.key(b)
    }
}

/// Catalog units of a POSIX name: decomposed, `:` stored as `/`.
pub fn catalog_units(name: &str) -> Vec<u16> {
    let mut units = decompose_str(name);
    for u in &mut units {
        if *u == u16::from(b':') {
            *u = u16::from(b'/');
        }
    }
    units
}

/// The name as the volume stores and lists it (POSIX view).
pub fn stored(name: &str) -> String {
    String::from_utf16_lossy(&decompose_str(name))
}

/// True when the volume must accept `name` for a new entry.
pub fn is_valid(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
        && catalog_units(name).len() <= MAX_NAME_UNITS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_follow_tn1150() {
        let ci = NameRules::CaseInsensitive;
        let cs = NameRules::CaseSensitive;
        assert!(ci.same("caf\u{e9}", "CAFE\u{301}"));
        assert!(cs.same("caf\u{e9}", "cafe\u{301}"));
        assert!(!cs.same("a", "A"));
        // Ignorable code points vanish on HFS+ only.
        assert!(ci.same("a\u{200C}b", "ab"));
        assert!(!cs.same("a\u{200C}b", "ab"));
        // TN1150 does not decompose U+2126 OHM SIGN.
        assert!(!ci.same("\u{2126}", "\u{3a9}"));
        // Hangul syllables decompose to jamo.
        assert_eq!(stored("\u{AC00}"), "\u{1100}\u{1161}");
        // ':' sorts as '/'.
        assert!(ci.key("a:") < ci.key("a0"));
        assert!(!is_valid(""));
        assert!(!is_valid("a/b"));
        assert!(!is_valid(".."));
        assert!(is_valid("..."));
        assert!(is_valid(&"x".repeat(255)));
        assert!(!is_valid(&"\u{e9}".repeat(128)));
    }
}
