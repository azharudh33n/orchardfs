# Research: HFS+/APFS formats, crates, licenses, fixtures (2026-11-30)

Source: Lead Researcher (formats) report.

## Recommendation

- Write our own HFS+ and APFS readers. Depend on crates only for codecs.
- License: MIT OR Apache-2.0.
- Clean-room: implement from Apple TN1150 and Apple File System Reference. GPL/LGPL/CPL sources (apfs-fuse, linux-apfs-rw, apfsprogs, hfsexplorer, Linux hfsplus, libfsapfs/libfshfs, Sleuth Kit) may be read for understanding and used for differential testing only. Never port code from them. MIT Rust crates (`hfsplus`/`apfs` from Dil4rd/dpp, `fstool`) may be used as test oracles; any borrowed code needs attribution.
- v0.1 read-only scope:
  - HFS+/HFSX: volume header, catalog B-tree, extents overflow, attributes B-tree (xattrs, resource forks), file and directory hard links, decmpfs, TN1150 Unicode compare (HFSX: use `keyCompareType`).
  - Dirty journal: TN1150 says replay or refuse. Replay into an in-memory overlay; never write to the device.
  - APFS: newest valid checkpoint, object map, every volume in the container, fs tree, inodes, directory records (hashed and unhashed), extents, xattrs (inline and stream), decmpfs, snapshots (read-only), sealed volumes (read, no integrity check).
  - v0.2: APFS software encryption (PBKDF2-SHA256, RFC 3394 key unwrap, AES-XTS via RustCrypto `pbkdf2`, `aes-kw`, `xts-mode`).
  - Out of scope: Fusion, T2/Apple Silicon hardware encryption.
- Fixtures: images made on macOS (GitHub Actions macOS runner, `hdiutil`, `ditto --hfsCompression`, `xattr`, `ln`) are the reference.

## Specs

- TN1150: https://developer.apple.com/library/archive/technotes/tn/tn1150.html (last revision 2004). No decmpfs, no directory hard links. Use its Unicode decomposition and case-folding tables, not generic NFD.
- Apple File System Reference: https://developer.apple.com/support/apple-file-system/Apple-File-System-Reference.pdf (2020-06-22). No decmpfs format; key-blob details partial.

## Codecs

- `lzfse_rust` 0.2.1 (MIT OR Apache-2.0): LZFSE. LZVN not public.
- `lzvn` 0.1.1 (Apache-2.0): clean-room LZVN, early.
- `cmpfs` 0.1.0 (MIT): decmpfs types 1, 3/4, 7/8, 9/10, 11/12. No LZBITMAP (13/14).
- `flate2` / `miniz_oxide`: zlib.
- LZBITMAP: no Rust decoder. Gap.

## Fixture options

- macOS runner: only source of Apple-exact compression, hard links, snapshots, encryption.
- Linux: hfsprogs (`mkfs.hfsplus`), apfsprogs (`mkapfs`), apfs-dkms (write). WSL2 kernel likely lacks the modules; use a VM or CI runner.
- Public: dfVFS `test_data` (`apfs.raw`, `apfs_encrypted.dmg`, `hfsplus.raw`, `hfsplus_zlib.dmg`).

## Gaps

- APFS name hash (CRC32C over normalized, case-folded UTF-32 + length) is from memory; verify against fixtures.
- Apple patents not researched.
