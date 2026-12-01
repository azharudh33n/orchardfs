//! Reversible mapping between Mac file names and Windows file names.
//!
//! Mac names (POSIX view, as the readers return them) may contain characters
//! Windows does not allow, and macOS stores names decomposed (NFD) while
//! Windows software expects composed (NFC) text.
//!
//! [`to_windows`] composes the name to NFC, then maps each character below
//! to a Unicode private-use character:
//!
//! | Mac character | Windows character |
//! |---|---|
//! | U+0000..U+001F (NUL and controls) | U+F000..U+F01F |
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
//! | last character of a reserved device name (see below) | U+F000 + code |
//! | bidi embedding/override U+202A..U+202E | U+F22A..U+F22E |
//! | bidi isolate U+2066..U+2069 | U+F266..U+F269 |
//!
//! Most rows map `c` to `U+F000 + c`, the convention used by Cygwin, WSL
//! (DrvFs) and the Samba/macOS SMB "private" character encoding, so names
//! copied between those tools keep their meaning.
//!
//! **Reserved device names.** Win32 opens a device, not a file, for `CON`,
//! `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0`..`COM9` and
//! `LPT0`..`LPT9` (also with superscript digits `¹²³`), in any case, alone
//! or followed by spaces or an extension (`con.txt`, `Nul .tar.gz`). For
//! such a name the last character of the part before the first `.` (spaces
//! excluded) is mapped to `U+F000 + code`: `CON.txt` becomes
//! `CO\u{F04E}.txt`, `lpt¹` becomes `lpt\u{F0B9}`.
//!
//! **Bidirectional controls.** Embedding, override and isolate controls
//! reorder the characters displayed after them, so `invoice\u{202E}fdp.exe`
//! shows as `invoiceexe.pdf`. They are mapped to private-use characters
//! (`U+F200 + (c - U+2000)`) so Explorer shows the name in stored order.
//!
//! [`from_windows`] maps every character in the table's right column back
//! (a reserved-name character only in that position). A Mac name that
//! already contains one of those private-use characters is ambiguous;
//! lookups first try the reverse-mapped name, then the name as given, so it
//! still opens (see `fs.rs`).

use unicode_normalization::UnicodeNormalization;

const PRIVATE_BASE: u32 = 0xF000;
/// Bidi controls map to `U+F000 + (c - BIDI_SHIFT)`: U+202A to U+F22A,
/// clear of the U+F000..U+F0FF range used for every other character.
const BIDI_SHIFT: u32 = 0x1E00;

/// Characters Windows never allows in a name component.
fn is_illegal(c: char) -> bool {
    matches!(
        c,
        '\0'..='\u{1f}' | '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|'
    )
}

/// Bidi embedding, override and isolate controls (they can make a name
/// display with a fake extension).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn to_private(c: char) -> char {
    let code = if is_bidi_control(c) {
        c as u32 - BIDI_SHIFT
    } else {
        c as u32
    };
    char::from_u32(PRIVATE_BASE + code).unwrap_or(c)
}

/// The character that [`to_private`] maps to `p`, if any.
fn from_private(p: char) -> Option<char> {
    let off = (p as u32).checked_sub(PRIVATE_BASE)?;
    if off < 0x100 {
        char::from_u32(off)
    } else {
        char::from_u32(off + BIDI_SHIFT).filter(|&c| is_bidi_control(c))
    }
}

/// Characters mapped back wherever they appear.
fn maps_anywhere(c: char) -> bool {
    is_illegal(c) || is_bidi_control(c) || c == '.' || c == ' '
}

/// Length of the part of `name` that Win32 compares with the reserved
/// device names: the characters before the first `.`, without trailing
/// spaces.
fn device_stem_len(name: &[char]) -> usize {
    let stem = name.iter().position(|&c| c == '.').unwrap_or(name.len());
    name[..stem]
        .iter()
        .rposition(|&c| c != ' ')
        .map_or(0, |i| i + 1)
}

/// True for `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM0`..`COM9`,
/// `LPT0`..`LPT9` and `COM¹²³`/`LPT¹²³`, in any case.
fn is_reserved_stem(stem: &[char]) -> bool {
    let upper: String = stem.iter().map(char::to_ascii_uppercase).collect();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        s => match (s.get(..3), stem.get(3), stem.len()) {
            (Some("COM" | "LPT"), Some(&d), 4) => {
                d.is_ascii_digit() || matches!(d, '\u{b9}' | '\u{b2}' | '\u{b3}')
            }
            _ => false,
        },
    }
}

/// Windows name for a Mac name: NFC, characters from the table mapped.
pub fn to_windows(mac: &str) -> String {
    let mut out: Vec<char> = mac
        .nfc()
        .map(|c| {
            if is_illegal(c) || is_bidi_control(c) {
                to_private(c)
            } else {
                c
            }
        })
        .collect();
    if let Some(last) = out.last_mut() {
        if *last == '.' || *last == ' ' {
            *last = to_private(*last);
        }
    }
    let n = device_stem_len(&out);
    if n > 0 && is_reserved_stem(&out[..n]) {
        out[n - 1] = to_private(out[n - 1]);
    }
    out.into_iter().collect()
}

/// Mac name (still NFC) for a Windows name: private-use characters from
/// the table mapped back.
pub fn from_windows(win: &str) -> String {
    let mut chars: Vec<char> = win.chars().collect();
    // The reserved-name mark: the last character of the device stem, when
    // the stem with that character mapped back is a reserved name.
    let n = device_stem_len(&chars);
    let device_mark = n.checked_sub(1).and_then(|i| {
        let orig = from_private(chars[i])?;
        let mut stem = chars[..n].to_vec();
        stem[i] = orig;
        is_reserved_stem(&stem).then_some((i, orig))
    });
    for c in chars.iter_mut() {
        if let Some(orig) = from_private(*c).filter(|&o| maps_anywhere(o)) {
            *c = orig;
        }
    }
    if let Some((i, orig)) = device_mark {
        chars[i] = orig;
    }
    chars.into_iter().collect()
}

/// Why a Windows name can't become a Mac name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Empty, `.` or `..`.
    Reserved,
    /// Maps back to a character a Mac (POSIX) name can't hold: `/` (from
    /// U+F02F) or NUL (from U+F000).
    Unrepresentable,
}

/// Mac name for a new file, folder or rename target named `win` in
/// Windows: [`from_windows`], refusing names that cannot exist on a Mac
/// volume. The file system converts the result to its on-disk form (NFD,
/// length limits).
pub fn new_mac_name(win: &str) -> Result<String, NameError> {
    let mac = from_windows(win);
    if mac.is_empty() || mac == "." || mac == ".." {
        return Err(NameError::Reserved);
    }
    if mac.contains(['/', '\0']) {
        return Err(NameError::Unrepresentable);
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn new_names_map_back_and_refuse_what_a_mac_cannot_store() {
        assert_eq!(new_mac_name("report.docx"), Ok("report.docx".into()));
        assert_eq!(new_mac_name("a\u{F03A}b"), Ok("a:b".into()));
        assert_eq!(new_mac_name("what\u{F03F}\u{F02E}"), Ok("what?.".into()));
        assert_eq!(new_mac_name("CO\u{F04E}.txt"), Ok("CON.txt".into()));
        assert_eq!(new_mac_name("~$doc.docx"), Ok("~$doc.docx".into()));
        assert_eq!(new_mac_name("caf\u{e9}"), Ok("caf\u{e9}".into()));
        for bad in ["", ".", ".."] {
            assert_eq!(new_mac_name(bad), Err(NameError::Reserved), "{bad:?}");
        }
        for bad in ["a\u{F02F}b", "\u{F000}", "x\u{F000}y"] {
            assert_eq!(
                new_mac_name(bad),
                Err(NameError::Unrepresentable),
                "{bad:?}"
            );
        }
        // A name that lists as `..\u{F02E}` ("..." on the Mac) is fine.
        assert_eq!(new_mac_name("..\u{F02E}"), Ok("...".into()));
    }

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
        // NUL no longer truncates the name.
        assert_eq!(to_windows("a\0x"), "a\u{F000}x");
        assert_eq!(from_windows("a\u{F000}x"), "a\0x");
    }

    #[test]
    fn reserved_device_names() {
        for (mac, win) in [
            ("CON", "CO\u{F04E}"),
            ("con", "co\u{F06E}"),
            ("Nul.txt", "Nu\u{F06C}.txt"),
            ("PRN.tar.gz", "PR\u{F04E}.tar.gz"),
            ("aux .txt", "au\u{F078} .txt"),
            ("COM0", "COM\u{F030}"),
            ("lpt9.log", "lpt\u{F039}.log"),
            ("COM\u{b9}", "COM\u{F0B9}"),
            ("LPT\u{b3}.x", "LPT\u{F0B3}.x"),
            ("CONIN$", "CONIN\u{F024}"),
            ("conout$.txt", "conout\u{F024}.txt"),
        ] {
            assert_eq!(to_windows(mac), win, "{mac:?}");
            assert_eq!(from_windows(win), mac, "{mac:?}");
        }
        // Not reserved: other names, and names Win32 does not reduce to a
        // device (trailing dot or space are mapped first).
        for name in [
            "CONSOLE",
            "COM10",
            "LPT",
            "xCON",
            " CON",
            ".CON",
            "CON\u{301}",
            "COMA",
            "NUL\u{F06C}",
        ] {
            assert_eq!(to_windows(name), name.nfc().collect::<String>(), "{name:?}");
        }
        assert_eq!(to_windows("CON."), "CON\u{F02E}");
        assert_eq!(to_windows("CON "), "CON\u{F020}");
        // A private-use character in another position is left alone.
        assert_eq!(from_windows("\u{F04E}CO"), "\u{F04E}CO");
        assert_eq!(from_windows("CO\u{F04E}x"), "CO\u{F04E}x");
    }

    #[test]
    fn bidi_controls_are_neutralised() {
        // "invoice<RLO>fdp.exe" would display as "invoiceexe.pdf".
        let spoof = "invoice\u{202E}fdp.exe";
        let w = to_windows(spoof);
        assert_eq!(w, "invoice\u{F22E}fdp.exe");
        assert_eq!(from_windows(&w), spoof);
        for c in ('\u{202A}'..='\u{202E}').chain('\u{2066}'..='\u{2069}') {
            let w = to_windows(&format!("a{c}b"));
            assert!(!w.chars().any(is_bidi_control), "{w:?}");
            assert_eq!(from_windows(&w), format!("a{c}b"));
        }
        // Other private-use characters in U+F2xx are not touched.
        assert_eq!(
            from_windows("\u{F200}\u{F22F}\u{F265}"),
            "\u{F200}\u{F22F}\u{F265}"
        );
    }

    #[test]
    fn composes_nfd_names() {
        let nfd = "cafe\u{301}.txt";
        assert_eq!(to_windows(nfd), "caf\u{e9}.txt");
        assert_eq!(from_windows(&to_windows(nfd)), "caf\u{e9}.txt");
        assert_eq!(to_windows("U\u{308}ni:"), "\u{dc}ni\u{F03A}");
    }

    /// What Windows must never see in a mapped name.
    fn assert_safe(w: &str) {
        assert!(!w.chars().any(is_illegal), "{w:?}");
        assert!(!w.chars().any(is_bidi_control), "{w:?}");
        assert!(!w.ends_with('.') && !w.ends_with(' '), "{w:?}");
        let chars: Vec<char> = w.chars().collect();
        let n = device_stem_len(&chars);
        assert!(!is_reserved_stem(&chars[..n]), "{w:?}");
    }

    #[test]
    fn mapped_names_are_legal_on_windows() {
        for name in [
            "a:b",
            "x?",
            "end.",
            "end ",
            "\u{1}",
            "a/b",
            "a\\b",
            "\0",
            "nul",
            "CoM1.c",
            "x\u{2067}y",
        ] {
            assert_safe(&to_windows(name));
        }
    }

    /// Characters that stress the mapping: every illegal one, dot, space,
    /// NUL, bidi controls, device-name letters, letters, combining marks,
    /// emoji, CJK.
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
                '\0',
                '\u{1}',
                '\r',
                '\u{1f}',
                'a',
                'Z',
                '0',
                '-',
                '_',
                '$',
                'n',
                'L',
                '\u{b9}',
                '\u{e9}',
                '\u{301}',
                '\u{308}',
                '\u{c5}',
                '\u{1f600}',
                '\u{65e5}',
                '\u{1100}',
                '\u{1161}',
                '\u{202A}',
                '\u{202E}',
                '\u{2066}',
                '\u{2069}',
            ]),
            any::<char>().prop_filter("no private-use mapping targets", |c| {
                !(0xF000..=0xF2FF).contains(&(*c as u32))
            }),
        ]
    }

    /// Names built around a reserved device name in random case, with
    /// optional spaces, extension and noise.
    fn device_name() -> impl Strategy<Value = String> {
        let stems = prop::sample::select(vec![
            "con",
            "prn",
            "aux",
            "nul",
            "conin$",
            "conout$",
            "com0",
            "com9",
            "lpt1",
            "com\u{b9}",
            "lpt\u{b2}",
            "com\u{b3}",
        ]);
        (
            stems,
            prop::collection::vec(any::<bool>(), 7),
            prop::sample::select(vec!["", " ", "  "]),
            prop::sample::select(vec!["", ".", ".txt", ". x", ".a.b", ".tar.gz"]),
            prop::collection::vec(tricky_char(), 0..3),
        )
            .prop_map(|(stem, upper, spaces, ext, tail)| {
                let mut s: String = stem
                    .chars()
                    .zip(upper.iter().cycle())
                    .map(|(c, &u)| if u { c.to_ascii_uppercase() } else { c })
                    .collect();
                s.push_str(spaces);
                s.push_str(ext);
                s.extend(tail);
                s
            })
    }

    fn any_name() -> impl Strategy<Value = String> {
        prop_oneof![
            prop::collection::vec(tricky_char(), 1..40).prop_map(|c| c.into_iter().collect()),
            device_name(),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        #[test]
        fn round_trip(mac in any_name()) {
            let win = to_windows(&mac);
            prop_assert!(!win.chars().any(is_illegal));
            prop_assert!(!win.chars().any(is_bidi_control));
            prop_assert!(!win.ends_with('.') && !win.ends_with(' '));
            let chars: Vec<char> = win.chars().collect();
            let n = device_stem_len(&chars);
            prop_assert!(!is_reserved_stem(&chars[..n]), "{:?}", win);
            // Back to the Mac name, in NFC (lookups are normalization-insensitive).
            prop_assert_eq!(from_windows(&win), mac.nfc().collect::<String>());
            // Stable: mapping the NFC form gives the same Windows name.
            prop_assert_eq!(to_windows(&from_windows(&win)), win);
        }

        #[test]
        fn distinct_nfc_names_stay_distinct(a in any_name(), b in any_name()) {
            if a.nfc().ne(b.nfc()) {
                prop_assert_ne!(to_windows(&a), to_windows(&b));
            }
        }
    }
}
