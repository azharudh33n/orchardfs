//! Reversible mapping between Mac file names and Windows file names.
//!
//! Mac names (POSIX view, as the readers return them) may contain characters
//! Windows does not allow, and macOS stores names decomposed (NFD) while
//! Windows software expects composed (NFC) text.
//!
//! [`to_windows`] composes the name to NFC, then maps each character below
//! to the Unicode private-use character `U+F000 + code`:
//!
//! | Mac character | Windows character |
//! |---|---|
//! | U+0001..U+001F (control) | U+F001..U+F01F |
//! | `"` | U+F022 |
//! | `*` | U+F02A |
//! | `/` (never in POSIX names; mapped for safety) | U+F02F |
//! | `:` (shown as `/` by Finder) | U+F03A |
//! | `<` | U+F03C |
//! | `>` | U+F03E |
//! | `?` | U+F03F |
//! | `\` | U+F05C |
//! | `\|` | U+F07C |
//! | `.` as the last character | U+F02E |
//! | space as the last character | U+F020 |
//!
//! This is the convention used by Cygwin, WSL (DrvFs) and the Samba/macOS
//! SMB "private" character encoding, so names copied between those tools
//! keep their meaning. [`from_windows`] maps every character in the table's
//! right column back. A Mac name that already contains one of those
//! private-use characters is ambiguous; lookups first try the reverse-mapped
//! name, then the name as given, so it still opens (see `fs.rs`).

use unicode_normalization::UnicodeNormalization;

const PRIVATE_BASE: u32 = 0xF000;

/// Characters Windows never allows in a name component.
fn is_illegal(c: char) -> bool {
    matches!(
        c,
        '\u{1}'..='\u{1f}' | '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|'
    )
}

fn to_private(c: char) -> char {
    char::from_u32(PRIVATE_BASE + c as u32).unwrap_or(c)
}

/// Windows name for a Mac name: NFC, illegal characters mapped.
pub fn to_windows(mac: &str) -> String {
    let mut out: Vec<char> = mac
        .nfc()
        .map(|c| if is_illegal(c) { to_private(c) } else { c })
        .collect();
    if let Some(last) = out.last_mut() {
        if *last == '.' || *last == ' ' {
            *last = to_private(*last);
        }
    }
    out.into_iter().collect()
}

/// Mac name (still NFC) for a Windows name: private-use characters from
/// the table mapped back.
pub fn from_windows(win: &str) -> String {
    win.chars()
        .map(|c| {
            let code = c as u32;
            match code.checked_sub(PRIVATE_BASE).and_then(char::from_u32) {
                Some(orig) if is_illegal(orig) || orig == '.' || orig == ' ' => orig,
                _ => c,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn examples() {
        assert_eq!(to_windows("a:b"), "a\u{F03A}b");
        assert_eq!(to_windows("what?"), "what\u{F03F}");
        assert_eq!(
            to_windows(r#"<"*|\>"#),
            "\u{F03C}\u{F022}\u{F02A}\u{F07C}\u{F05C}\u{F03E}"
        );
        assert_eq!(to_windows("trailing."), "trailing\u{F02E}");
        assert_eq!(to_windows("trailing "), "trailing\u{F020}");
        assert_eq!(to_windows("a. ."), "a. \u{F02E}");
        assert_eq!(to_windows(".hidden"), ".hidden");
        assert_eq!(to_windows("..."), "..\u{F02E}");
        assert_eq!(to_windows("Icon\r"), "Icon\u{F00D}");
        assert_eq!(to_windows("plain name.txt"), "plain name.txt");
    }

    #[test]
    fn composes_nfd_names() {
        let nfd = "cafe\u{301}.txt";
        assert_eq!(to_windows(nfd), "caf\u{e9}.txt");
        assert_eq!(from_windows(&to_windows(nfd)), "caf\u{e9}.txt");
        assert_eq!(to_windows("U\u{308}ni:"), "\u{dc}ni\u{F03A}");
    }

    #[test]
    fn mapped_names_are_legal_on_windows() {
        for name in ["a:b", "x?", "end.", "end ", "\u{1}", "a/b", "a\\b"] {
            let w = to_windows(name);
            assert!(!w.chars().any(is_illegal), "{w:?}");
            assert!(!w.ends_with('.') && !w.ends_with(' '), "{w:?}");
        }
    }

    /// Characters that stress the mapping: every illegal one, dot, space,
    /// letters, combining marks, emoji, CJK.
    fn tricky_char() -> impl Strategy<Value = char> {
        prop_oneof![
            prop::sample::select(vec![
                ':',
                '"',
                '*',
                '<',
                '>',
                '?',
                '\\',
                '|',
                '/',
                '.',
                ' ',
                '\u{1}',
                '\r',
                '\u{1f}',
                'a',
                'Z',
                '0',
                '-',
                '_',
                '\u{e9}',
                '\u{301}',
                '\u{308}',
                '\u{c5}',
                '\u{1f600}',
                '\u{65e5}',
                '\u{1100}',
                '\u{1161}',
            ]),
            any::<char>().prop_filter("no private-use mapping targets", |c| {
                !(0xF000..=0xF07F).contains(&(*c as u32)) && *c != '\0'
            }),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn round_trip(chars in prop::collection::vec(tricky_char(), 1..40)) {
            let mac: String = chars.into_iter().collect();
            let win = to_windows(&mac);
            prop_assert!(!win.chars().any(is_illegal));
            prop_assert!(!win.ends_with('.') && !win.ends_with(' '));
            // Back to the Mac name, in NFC (lookups are normalization-insensitive).
            prop_assert_eq!(from_windows(&win), mac.nfc().collect::<String>());
            // Stable: mapping the NFC form gives the same Windows name.
            prop_assert_eq!(to_windows(&from_windows(&win)), win);
        }

        #[test]
        fn distinct_nfc_names_stay_distinct(
            a in prop::collection::vec(tricky_char(), 1..12),
            b in prop::collection::vec(tricky_char(), 1..12),
        ) {
            let (a, b): (String, String) = (a.into_iter().collect(), b.into_iter().collect());
            if a.nfc().ne(b.nfc()) {
                prop_assert_ne!(to_windows(&a), to_windows(&b));
            }
        }
    }
}
