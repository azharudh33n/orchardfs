# Orchard brand

Tagline: **Mac drives, at home on Windows.**

Orchard is an independent project. It is not affiliated with Apple Inc. Do not use the Apple logo, an apple shape, Apple fonts or Apple product images anywhere in Orchard material. Do not put "Mac" in the logo.

## The mark: the tile leaf

A square, the shape of a Windows tile, with two opposite corners rounded so that it becomes a leaf. The top-right corner stays sharp (the leaf tip), the bottom-left corner stays sharp (the stem). The midrib runs from stem to tip and splits the leaf into a light half and a deep half: two systems, one leaf.

- Construction: square of side `s`; top-left and bottom-right corners have radius `0.7 s`.
- Small sizes are drawn on the pixel grid (see `LEAF_FIT` in `build.py`), so the straight edges are crisp at 16 px.
- The single-colour version (`mark-mono.svg`, tray icons at 24 px and up) cuts the midrib out instead of using two tones. At 16 and 20 px the tray glyph is the plain silhouette.

## Files

| File | Use |
| --- | --- |
| `mark.svg` | Full-colour mark, any background |
| `mark-mono.svg` | One colour; follows the viewer's light/dark setting |
| `wordmark.svg`, `wordmark-on-light.svg`, `wordmark-on-dark.svg` | Wordmark alone |
| `lockup.svg`, `lockup-on-light.svg`, `lockup-on-dark.svg` | Mark + wordmark, horizontal |
| `orchard.ico` | App icon: 16, 20, 24, 32, 40, 48, 64, 256 px |
| `orchard-drive.ico` | Drive icon for Explorer `DriveIcons`: same sizes |
| `tray/tray-light-taskbar-*.png`, `tray/tray-dark-taskbar-*.png` (+ `.ico`) | Tray glyphs, 16, 20, 24, 32 px |
| `png/` | PNG renders of every icon size and the mark |
| `hero.png` | README hero, 1280 x 640 |
| `contact-sheet.png` | Every icon size, zoomed and 1:1, on light and dark |
| `build.py` | Rebuilds everything above (needs ImageMagick 7) |

The adaptive SVGs (`wordmark.svg`, `lockup.svg`, `mark-mono.svg`) switch ink with `prefers-color-scheme`. Use the `-on-light` / `-on-dark` files where the background is fixed, for example in print or on a coloured panel.

## Palette

| Name | Hex | OKLCH | Use |
| --- | --- | --- | --- |
| Sprout | `#76BB40` | 0.72 0.17 134 | Light half of the leaf. Not for text. |
| Grove | `#006A47` | 0.46 0.105 163 | Deep half of the leaf. Primary brand colour. Accent in the light theme (6.4:1 on white). |
| Canopy | `#75D079` | 0.78 0.15 145 | Accent in the dark theme, with Bark text on it. |
| Bark | `#161C19` | 0.22 0.012 160 | Ink: wordmark and text on light backgrounds. |
| Mist | `#F2F6F1` | 0.97 0.008 140 | Paper: wordmark and text on dark backgrounds. |
| Night | `#063725` | 0.30 0.06 163 | Deep brand background (hero, banners). |

In the app, the colour strategy is restrained: Windows 11 Fluent neutrals over Mica, with Grove (light) or Canopy (dark) as the only accent. The accent marks primary actions, the selected page, mounted drive letters and capacity bars. Nothing else.

## Type

- **Wordmark:** custom monoline geometric lowercase, drawn as paths in `build.py` (one bowl radius, one stem width). It needs no font. The `r` and `c` terminals are cut on the 45 degree diagonal, the same angle as the leaf's midrib.
- **App and documents:** Segoe UI Variable (Display for titles, Text for body, Small for captions), the Windows 11 system face. Fallback: Segoe UI, system-ui.
- Never set the wordmark in a typeface. Never use San Francisco, New York or other Apple fonts.

## Clear space and minimum size

- Clear space around the mark: half the mark's height on every side.
- Clear space around the lockup: the height of the leaf, measured from the leaf box.
- Minimum size: mark 16 px (use the pixel-tuned `png/app-16.png`); lockup 96 px wide.

## Do not

- Rotate, mirror or re-proportion the leaf. The tip points up and to the right.
- Swap the tones (deep half on top) or recolour the leaf outside the palette.
- Add a stem, a fruit, a bite or any round body to the leaf.
- Put the full-colour mark on Sprout or Grove backgrounds; use `mark-mono.svg` in Mist there.
- Add shadows, glows, outlines or gradients to the mark. (The 48 px and larger app icon sizes carry a subtle built-in gradient; that is the only exception.)
